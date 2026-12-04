package detector

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// GeoConfig configures reactive geofencing evaluation for log lines and client IPs.
type GeoConfig struct {
	// CountryField is an optional JSON log key (or dot-separated path) carrying a 2-letter country code
	// (e.g. "cf_ipcountry", "country_code", "headers.cf-ipcountry").
	CountryField string
	// CountryRegex is an optional regex with a named (?P<country>...) capture group for extracting
	// country codes from non-JSON log lines.
	CountryRegex string
	// MMDBPath is an optional path to a local MaxMind GeoLite2-Country or DB-IP Country Lite .mmdb file.
	MMDBPath string
	// DenyCountries lists ISO-3166 alpha-2 country codes (case-insensitive) that trigger a geo match.
	DenyCountries []string
	// AllowCountries lists ISO-3166 alpha-2 country codes (case-insensitive) permitted without triggering a match.
	// When non-empty, any resolved country not in AllowCountries triggers a geo match.
	AllowCountries []string
	// InstantBan triggers an immediate 1-strike ban when a geo match occurs.
	InstantBan bool
	// BanDurationMultiplier scales the ban duration when a geo match occurs (default 1).
	BanDurationMultiplier int32
}

// GeoDecision describes the outcome of evaluating a log line and IP against a GeoEvaluator.
type GeoDecision struct {
	Country            string
	Matched            bool
	InstantBan         bool
	DurationMultiplier int32
}

// GeoEvaluator resolves client countries via log fields/regex (zero-DB fast path) or an MMDB database,
// and evaluates DenyCountries / AllowCountries policies.
type GeoEvaluator struct {
	countryField       string
	countryRe          *regexp.Regexp
	countryGroupIdx    int
	reader             *MMDBReader
	ownsReader         bool
	denyCountries      map[string]struct{}
	allowCountries     map[string]struct{}
	instantBan         bool
	durationMultiplier int32
}

// NewGeoEvaluator constructs a GeoEvaluator from cfg, opening cfg.MMDBPath if specified.
func NewGeoEvaluator(cfg GeoConfig) (*GeoEvaluator, error) {
	return newGeoEvaluator(cfg, nil)
}

// NewGeoEvaluatorWithReader constructs a GeoEvaluator using a caller-provided MMDBReader.
// The caller retains ownership of reader's lifecycle (Close/Reload on GeoEvaluator will not close it).
func NewGeoEvaluatorWithReader(cfg GeoConfig, reader *MMDBReader) (*GeoEvaluator, error) {
	return newGeoEvaluator(cfg, reader)
}

func newGeoEvaluator(cfg GeoConfig, reader *MMDBReader) (*GeoEvaluator, error) {
	var countryRe *regexp.Regexp
	countryGroupIdx := -1
	if cfg.CountryRegex != "" {
		re, err := regexp.Compile(cfg.CountryRegex)
		if err != nil {
			return nil, fmt.Errorf("invalid countryRegex %q: %w", cfg.CountryRegex, err)
		}
		idx := re.SubexpIndex("country")
		if idx <= 0 {
			return nil, fmt.Errorf("countryRegex %q must define named capture group (?P<country>...)", cfg.CountryRegex)
		}
		countryRe = re
		countryGroupIdx = idx
	}

	deny := make(map[string]struct{}, len(cfg.DenyCountries))
	for _, raw := range cfg.DenyCountries {
		if code := normalizeCountryCode(raw); code != "" {
			deny[code] = struct{}{}
		}
	}

	allow := make(map[string]struct{}, len(cfg.AllowCountries))
	for _, raw := range cfg.AllowCountries {
		if code := normalizeCountryCode(raw); code != "" {
			allow[code] = struct{}{}
		}
	}

	ownsReader := false
	if reader == nil && cfg.MMDBPath != "" {
		r, err := OpenMMDB(cfg.MMDBPath)
		if err != nil {
			return nil, err
		}
		reader = r
		ownsReader = true
	}

	mult := cfg.BanDurationMultiplier
	if mult < 1 {
		mult = 1
	}

	return &GeoEvaluator{
		countryField:       strings.TrimSpace(cfg.CountryField),
		countryRe:          countryRe,
		countryGroupIdx:    countryGroupIdx,
		reader:             reader,
		ownsReader:         ownsReader,
		denyCountries:      deny,
		allowCountries:     allow,
		instantBan:         cfg.InstantBan,
		durationMultiplier: mult,
	}, nil
}

// Enabled reports whether the evaluator has at least one deny or allow country rule configured.
func (e *GeoEvaluator) Enabled() bool {
	return e != nil && (len(e.denyCountries) > 0 || len(e.allowCountries) > 0)
}

// Reload reloads the underlying MMDB file if this evaluator owns it.
func (e *GeoEvaluator) Reload() error {
	if e == nil || !e.ownsReader || e.reader == nil {
		return nil
	}
	return e.reader.Reload()
}

// Close releases the underlying MMDB reader if this evaluator owns it.
func (e *GeoEvaluator) Close() error {
	if e == nil || !e.ownsReader || e.reader == nil {
		return nil
	}
	return e.reader.Close()
}

// Evaluate resolves the client country for line/ip and returns the geofencing decision.
// Resolution order: CountryField (JSON) -> CountryRegex -> MMDBReader.LookupCountry(ip).
// Returns a safe no-op decision (Matched=false, DurationMultiplier=1) when unconfigured or country is unknown.
func (e *GeoEvaluator) Evaluate(line string, ip netip.Addr) GeoDecision {
	noop := GeoDecision{DurationMultiplier: 1}
	if !e.Enabled() {
		return noop
	}

	country := e.resolveCountry(line, ip)
	if country == "" {
		return noop
	}

	_, denied := e.denyCountries[country]
	notAllowed := false
	if len(e.allowCountries) > 0 {
		_, allowed := e.allowCountries[country]
		notAllowed = !allowed
	}

	if denied || notAllowed {
		return GeoDecision{
			Country:            country,
			Matched:            true,
			InstantBan:         e.instantBan,
			DurationMultiplier: e.durationMultiplier,
		}
	}

	return GeoDecision{
		Country:            country,
		Matched:            false,
		InstantBan:         false,
		DurationMultiplier: 1,
	}
}

func (e *GeoEvaluator) resolveCountry(line string, ip netip.Addr) string {
	if e.countryField != "" && line != "" {
		if code := extractCountryFromJSON(line, e.countryField); code != "" {
			return code
		}
	}

	if e.countryRe != nil && line != "" {
		matches := e.countryRe.FindStringSubmatch(line)
		if len(matches) > e.countryGroupIdx {
			if code := normalizeCountryCode(matches[e.countryGroupIdx]); code != "" {
				return code
			}
		}
	}

	if e.reader != nil && ip.IsValid() {
		if iso, ok, err := e.reader.LookupCountry(ip); err == nil && ok {
			if code := normalizeCountryCode(iso); code != "" {
				return code
			}
		}
	}

	return ""
}

func extractCountryFromJSON(line, field string) string {
	var obj map[string]any
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		return ""
	}
	if raw, ok := obj[field].(string); ok {
		if code := normalizeCountryCode(raw); code != "" {
			return code
		}
	}
	if !strings.Contains(field, ".") {
		return ""
	}
	cur := any(obj)
	for _, part := range strings.Split(field, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur, ok = m[part]
		if !ok {
			return ""
		}
	}
	if raw, ok := cur.(string); ok {
		return normalizeCountryCode(raw)
	}
	return ""
}

func normalizeCountryCode(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if len(s) != 2 {
		return ""
	}
	for i := 0; i < 2; i++ {
		c := s[i]
		isLetter := c >= 'A' && c <= 'Z'
		isDigit := c >= '0' && c <= '9'
		if !isLetter && !isDigit {
			return ""
		}
	}
	return s
}
