package detector

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
)

const (
	defaultRecidiveWindow = 24 * time.Hour
	defaultMultiplier     = 2
	pruneIntervalOps      = 256
)

type compiledPattern struct {
	re           *regexp.Regexp
	ipGroupIndex int
}

// Extractor compiles Fail2Ban failregex/ignoreregex rules and extracts client IPs from log lines.
type Extractor struct {
	patterns         []compiledPattern
	ignorePatterns   []*regexp.Regexp
	ipField          string
	trustedProxyHops int
}

// NewExtractor compiles a single pattern with optional JSON ipField and X-Forwarded-For proxy hops.
func NewExtractor(pattern, ipField string, trustedProxyHops int) (*Extractor, error) {
	return NewExtractorFromSpec(v1alpha1.DetectionSpec{
		Pattern:          pattern,
		IPField:          ipField,
		TrustedProxyHops: int32(trustedProxyHops),
	})
}

// NewExtractorFromSpec builds an Extractor from a BanPolicy's DetectionSpec,
// resolving any built-in preset and compiling all failregex and ignoreregex patterns.
func NewExtractorFromSpec(spec v1alpha1.DetectionSpec) (*Extractor, error) {
	if spec.TrustedProxyHops < 0 {
		return nil, fmt.Errorf("trustedProxyHops must be >= 0, got %d", spec.TrustedProxyHops)
	}

	var rawPatterns []string
	var rawIgnore []string

	if spec.Preset != "" {
		preset, err := ResolvePreset(spec.Preset)
		if err != nil {
			return nil, err
		}
		rawPatterns = append(rawPatterns, preset.Patterns...)
		rawIgnore = append(rawIgnore, preset.IgnorePatterns...)
	}

	if spec.Pattern != "" {
		rawPatterns = append(rawPatterns, spec.Pattern)
	}
	for _, p := range spec.Patterns {
		if p != "" {
			rawPatterns = append(rawPatterns, p)
		}
	}
	for _, p := range spec.IgnorePatterns {
		if p != "" {
			rawIgnore = append(rawIgnore, p)
		}
	}

	if len(rawPatterns) == 0 {
		return nil, fmt.Errorf("at least one detection pattern or preset must be specified")
	}

	compiled := make([]compiledPattern, 0, len(rawPatterns))
	for _, raw := range rawPatterns {
		re, err := regexp.Compile(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid detection pattern %q: %w", raw, err)
		}
		idx := re.SubexpIndex("ip")
		if spec.IPField == "" && idx <= 0 {
			return nil, fmt.Errorf("detection pattern %q must define named capture group (?P<ip>...) when ipField is empty", raw)
		}
		compiled = append(compiled, compiledPattern{
			re:           re,
			ipGroupIndex: idx,
		})
	}

	ignoreCompiled := make([]*regexp.Regexp, 0, len(rawIgnore))
	for _, raw := range rawIgnore {
		re, err := regexp.Compile(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid ignore pattern %q: %w", raw, err)
		}
		ignoreCompiled = append(ignoreCompiled, re)
	}

	return &Extractor{
		patterns:         compiled,
		ignorePatterns:   ignoreCompiled,
		ipField:          spec.IPField,
		trustedProxyHops: int(spec.TrustedProxyHops),
	}, nil
}

// ExtractIP evaluates ignoreregex first, then failregex patterns, and returns the normalized client IP.
func (e *Extractor) ExtractIP(line string) (string, bool) {
	for _, ignoreRe := range e.ignorePatterns {
		if ignoreRe.MatchString(line) {
			return "", false
		}
	}

	for _, pat := range e.patterns {
		if e.ipField != "" {
			if !pat.re.MatchString(line) {
				continue
			}
			var obj map[string]any
			if err := json.Unmarshal([]byte(line), &obj); err != nil {
				return "", false
			}
			val, ok := obj[e.ipField].(string)
			if !ok || val == "" {
				return "", false
			}
			return parseClientIP(val, e.trustedProxyHops)
		}

		if pat.ipGroupIndex <= 0 {
			continue
		}
		matches := pat.re.FindStringSubmatch(line)
		if len(matches) <= pat.ipGroupIndex {
			continue
		}
		return parseClientIP(matches[pat.ipGroupIndex], e.trustedProxyHops)
	}

	return "", false
}

func parseClientIP(raw string, trustedProxyHops int) (string, bool) {
	parts := strings.Split(raw, ",")
	idx := len(parts) - 1 - trustedProxyHops
	if idx < 0 {
		idx = 0
	}
	candidate := strings.TrimSpace(parts[idx])
	if candidate == "" {
		return "", false
	}

	if addr, err := netip.ParseAddr(candidate); err == nil {
		return addr.Unmap().String(), true
	}
	if ap, err := netip.ParseAddrPort(candidate); err == nil {
		return ap.Addr().Unmap().String(), true
	}
	return "", false
}

// SlidingWindow tracks per-IP log hits within findTime, enforces ignoreip allowlists,
// and remembers repeat offenses within recidiveWindow for bantime.increment escalation.
type SlidingWindow struct {
	mu        sync.Mutex
	maxRetry  int
	findTime  time.Duration
	allowlist []netip.Prefix
	hits      map[string][]time.Time
	offenses  map[string][]time.Time
	ops       int
}

// NewSlidingWindow initializes a thread-safe sliding window with optional IP/CIDR allowlist entries.
func NewSlidingWindow(maxRetry int, findTime time.Duration, allowlistCIDRs []string) (*SlidingWindow, error) {
	if maxRetry < 1 {
		return nil, fmt.Errorf("maxRetry must be >= 1, got %d", maxRetry)
	}
	if findTime <= 0 {
		return nil, fmt.Errorf("findTime must be > 0, got %s", findTime)
	}

	prefixes := make([]netip.Prefix, 0, len(allowlistCIDRs))
	for _, entry := range allowlistCIDRs {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if p, err := netip.ParsePrefix(trimmed); err == nil {
			masked := p.Masked()
			addr := masked.Addr().Unmap()
			bits := masked.Bits()
			if p.Addr().Is4In6() && bits >= 96 {
				bits -= 96
			}
			prefixes = append(prefixes, netip.PrefixFrom(addr, bits).Masked())
			continue
		}
		addr, err := netip.ParseAddr(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid allowlist IP or CIDR %q: %w", entry, err)
		}
		addr = addr.Unmap()
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		prefixes = append(prefixes, netip.PrefixFrom(addr, bits))
	}

	return &SlidingWindow{
		maxRetry:  maxRetry,
		findTime:  findTime,
		allowlist: prefixes,
		hits:      make(map[string][]time.Time),
		offenses:  make(map[string][]time.Time),
	}, nil
}

// IsAllowlisted reports whether ip matches any configured allowlist IP or CIDR.
func (w *SlidingWindow) IsAllowlisted(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range w.allowlist {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Record logs a matched event for ip at timestamp now.
// Returns (true, count) when maxRetry is reached within findTime (and resets the bucket).
func (w *SlidingWindow) Record(ip string, now time.Time) (bool, int) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false, 0
	}
	addr = addr.Unmap()
	for _, p := range w.allowlist {
		if p.Contains(addr) {
			return false, 0
		}
	}
	key := addr.String()

	w.mu.Lock()
	defer w.mu.Unlock()

	cutoff := now.Add(-w.findTime)
	w.ops++
	if w.ops%pruneIntervalOps == 0 {
		w.pruneHitsLocked(cutoff)
	}

	recent := w.hits[key][:0]
	for _, ts := range w.hits[key] {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	recent = append(recent, now)

	if len(recent) >= w.maxRetry {
		delete(w.hits, key)
		return true, len(recent)
	}
	w.hits[key] = recent
	return false, len(recent)
}

// NextBanDuration records an offense for ip and computes the effective ban duration,
// applying Fail2Ban-style bantime.increment / recidive escalation when inc.Enabled is true.
func (w *SlidingWindow) NextBanDuration(
	ip string,
	now time.Time,
	baseDuration time.Duration,
	inc *v1alpha1.BanIncrementSpec,
) (banDuration time.Duration, offenseCount int32, escalated bool) {
	if inc == nil || !inc.Enabled {
		return baseDuration, 1, false
	}

	key := normalizeOffenseKey(ip)

	recidiveWindow := inc.RecidiveWindow.Duration
	if recidiveWindow <= 0 {
		recidiveWindow = defaultRecidiveWindow
	}
	multiplier := int64(inc.Multiplier)
	if multiplier < 2 {
		multiplier = defaultMultiplier
	}
	maxDur := inc.MaxBanDuration.Duration

	w.mu.Lock()
	defer w.mu.Unlock()

	cutoff := now.Add(-recidiveWindow)
	w.ops++
	if w.ops%pruneIntervalOps == 0 {
		w.pruneOffensesLocked(cutoff)
	}

	recent := w.offenses[key][:0]
	for _, ts := range w.offenses[key] {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	recent = append(recent, now)
	w.offenses[key] = recent

	offenses := len(recent)
	dur := baseDuration
	for i := 1; i < offenses; i++ {
		if maxDur > 0 && dur >= maxDur {
			dur = maxDur
			break
		}
		if dur > time.Duration(math.MaxInt64/multiplier) {
			if maxDur > 0 {
				dur = maxDur
			} else {
				dur = time.Duration(math.MaxInt64)
			}
			break
		}
		dur *= time.Duration(multiplier)
	}

	if maxDur > 0 && dur > maxDur {
		dur = maxDur
	}

	return dur, int32(offenses), offenses > 1 && dur > baseDuration
}

func (w *SlidingWindow) pruneHitsLocked(cutoff time.Time) {
	for ip, timestamps := range w.hits {
		kept := timestamps[:0]
		for _, ts := range timestamps {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(w.hits, ip)
		} else {
			w.hits[ip] = kept
		}
	}
}

func (w *SlidingWindow) pruneOffensesLocked(cutoff time.Time) {
	for ip, timestamps := range w.offenses {
		kept := timestamps[:0]
		for _, ts := range timestamps {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(w.offenses, ip)
		} else {
			w.offenses[ip] = kept
		}
	}
}

func normalizeOffenseKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap().String()
	}
	if prefix, err := netip.ParsePrefix(trimmed); err == nil {
		addr := prefix.Addr().Unmap()
		bits := prefix.Bits()
		if prefix.Addr().Is4In6() && bits >= 96 {
			bits -= 96
		}
		if (addr.Is4() && bits == 32) || (addr.Is6() && bits == 128) {
			return addr.String()
		}
		return netip.PrefixFrom(addr, bits).Masked().String()
	}
	return trimmed
}

// HydrateOffenses pre-populates repeat-offense history so repeat offenders preserve their
// offenseCount and bantime.increment escalation across controller restarts.
func (w *SlidingWindow) HydrateOffenses(records map[string]OffenseRecord) {
	if len(records) == 0 {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.offenses == nil {
		w.offenses = make(map[string][]time.Time)
	}
	for k, rec := range records {
		rawIP := strings.TrimSpace(rec.IP)
		if rawIP == "" {
			rawIP = strings.TrimSpace(k)
		}
		if rawIP == "" || rec.Count <= 0 {
			continue
		}
		key := normalizeOffenseKey(rawIP)
		last := rec.LastOffense.UTC()
		if last.IsZero() {
			last = time.Now().UTC()
		}
		existing := w.offenses[key]
		targetCount := int(rec.Count)
		if len(existing) >= targetCount {
			continue
		}
		hydrated := make([]time.Time, targetCount)
		for i := range hydrated {
			hydrated[i] = last
		}
		// Preserve any newer in-memory timestamps if they already existed.
		if len(existing) > 0 {
			copy(hydrated[targetCount-len(existing):], existing)
		}
		w.offenses[key] = hydrated
	}
}

// ExportOffenses snapshots the current repeat-offense history into canonical OffenseRecords
// suitable for ConfigMap checkpoint persistence.
func (w *SlidingWindow) ExportOffenses(now time.Time) map[string]OffenseRecord {
	w.mu.Lock()
	defer w.mu.Unlock()

	out := make(map[string]OffenseRecord, len(w.offenses))
	for ip, timestamps := range w.offenses {
		if len(timestamps) == 0 {
			continue
		}
		cidr, err := normalizeOffenseCIDR(ip)
		if err != nil {
			continue
		}
		latest := timestamps[0]
		for _, ts := range timestamps[1:] {
			if ts.After(latest) {
				latest = ts
			}
		}
		if latest.IsZero() && !now.IsZero() {
			latest = now
		}
		rec := OffenseRecord{
			IP:          cidr,
			Count:       int32(len(timestamps)),
			LastOffense: latest.UTC(),
		}
		if cur, exists := out[cidr]; exists {
			out[cidr] = mergeOffenseRecord(cur, rec)
		} else {
			out[cidr] = rec
		}
	}
	return out
}
