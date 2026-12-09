package blocklist

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// DefaultRefreshInterval is used when SourceConfig.RefreshInterval is unset.
	DefaultRefreshInterval = 6 * time.Hour
	// DefaultMaxCIDRs is the default per-source blast-radius cap.
	DefaultMaxCIDRs = 2000
	// DefaultTimeout is the default HTTP/ConfigMap fetch timeout.
	DefaultTimeout = 15 * time.Second
	// DefaultMaxBytes is the default maximum response body size (5 MiB).
	DefaultMaxBytes int64 = 5 << 20

	defaultUserAgent = "fail2kube/blocklist"
)

// ErrBodyTooLarge is returned when a threat feed exceeds the configured MaxBytes limit.
var ErrBodyTooLarge = errors.New("blocklist: response body exceeds max size")

var builtInPresets = map[string]string{
	"spamhaus-drop":   "https://www.spamhaus.org/drop/drop.txt",
	"spamhaus-dropv6": "https://www.spamhaus.org/drop/dropv6.txt",
	"tor-exit":        "https://check.torproject.org/torbulkexitlist",
	"firehol-l1":      "https://iplists.firehol.org/files/firehol_level1.netset",
}

// PresetURL returns the URL for a built-in threat-feed preset name.
func PresetURL(name string) (string, bool) {
	u, ok := builtInPresets[strings.ToLower(strings.TrimSpace(name))]
	return u, ok
}

// PresetNames returns the sorted list of built-in threat-feed preset names.
func PresetNames() []string {
	names := make([]string, 0, len(builtInPresets))
	for name := range builtInPresets {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// ConfigMapRef identifies a Kubernetes ConfigMap key containing a CIDR list
// for air-gapped or custom blocklist deployments.
type ConfigMapRef struct {
	Namespace string
	Name      string
	Key       string
}

// SourceConfig configures a single threat-feed or blocklist source.
// Exactly one of Preset, URL, or ConfigMapRef must be set.
type SourceConfig struct {
	Name            string
	Preset          string
	URL             string
	ConfigMapRef    *ConfigMapRef
	RefreshInterval time.Duration
	MaxCIDRs        int
	Headers         map[string]string
	Timeout         time.Duration
}

// EffectiveRefreshInterval returns src.RefreshInterval or DefaultRefreshInterval when unset.
func (src SourceConfig) EffectiveRefreshInterval() time.Duration {
	if src.RefreshInterval <= 0 {
		return DefaultRefreshInterval
	}
	return src.RefreshInterval
}

// SourceKey returns the deterministic cache key for a SourceConfig.
func SourceKey(src SourceConfig) string {
	if name := strings.TrimSpace(src.Name); name != "" {
		return name
	}
	if preset := strings.ToLower(strings.TrimSpace(src.Preset)); preset != "" {
		return "preset:" + preset
	}
	if rawURL := strings.TrimSpace(src.URL); rawURL != "" {
		return "url:" + rawURL
	}
	if src.ConfigMapRef != nil {
		return fmt.Sprintf("configmap:%s/%s/%s",
			strings.TrimSpace(src.ConfigMapRef.Namespace),
			strings.TrimSpace(src.ConfigMapRef.Name),
			strings.TrimSpace(src.ConfigMapRef.Key),
		)
	}
	return ""
}

// SyncResult holds the outcome of syncing a single blocklist source.
type SyncResult struct {
	CIDRs        []string
	NotModified  bool
	Truncated    bool
	InvalidLines int
	ETag         string
	LastModified string
	FetchedAt    time.Time
}

type cachedEntry struct {
	cidrs        []string
	truncated    bool
	invalidLines int
	maxCIDRs     int
	etag         string
	lastModified string
	fetchedAt    time.Time
}

// Option configures a Syncer.
type Option func(*Syncer)

// WithHTTPClient sets the HTTP client used to fetch remote threat feeds.
func WithHTTPClient(c *http.Client) Option {
	return func(s *Syncer) {
		if c != nil {
			s.httpClient = c
		}
	}
}

// WithReader sets the Kubernetes client.Reader used to fetch ConfigMapRef sources.
func WithReader(r client.Reader) Option {
	return func(s *Syncer) {
		s.reader = r
	}
}

// WithMaxBytes sets the maximum allowed payload size in bytes per feed.
func WithMaxBytes(n int64) Option {
	return func(s *Syncer) {
		if n > 0 {
			s.maxBytes = n
		}
	}
}

// WithClock overrides the clock used for SyncResult.FetchedAt (primarily for testing).
func WithClock(now func() time.Time) Option {
	return func(s *Syncer) {
		if now != nil {
			s.now = now
		}
	}
}

// Syncer fetches, parses, and caches CIDR blocklists from HTTP(S) feeds and
// Kubernetes ConfigMaps. It is safe for concurrent use.
type Syncer struct {
	httpClient *http.Client
	reader     client.Reader
	maxBytes   int64
	now        func() time.Time

	mu    sync.RWMutex
	cache map[string]cachedEntry
}

// NewSyncer creates a new Syncer with optional configuration.
func NewSyncer(opts ...Option) *Syncer {
	s := &Syncer{
		httpClient: &http.Client{},
		maxBytes:   DefaultMaxBytes,
		now:        time.Now,
		cache:      make(map[string]cachedEntry),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func (s *Syncer) client() *http.Client {
	if s.httpClient != nil {
		return s.httpClient
	}
	return http.DefaultClient
}

func (s *Syncer) limitBytes() int64 {
	if s.maxBytes > 0 {
		return s.maxBytes
	}
	return DefaultMaxBytes
}

func (s *Syncer) currentTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// Sync fetches and parses a single blocklist source.
//
// For HTTP(S) sources, Sync sends If-None-Match and If-Modified-Since headers
// when cached validators are available. On HTTP 304 Not Modified, cached CIDRs
// are returned with NotModified set to true.
func (s *Syncer) Sync(ctx context.Context, src SourceConfig) (SyncResult, error) {
	if src.MaxCIDRs < 0 {
		return SyncResult{}, fmt.Errorf("blocklist: invalid maxCIDRs %d: must be >= 0", src.MaxCIDRs)
	}
	maxCIDRs := src.MaxCIDRs
	if maxCIDRs == 0 {
		maxCIDRs = DefaultMaxCIDRs
	}

	timeout := src.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	hasPreset := strings.TrimSpace(src.Preset) != ""
	hasURL := strings.TrimSpace(src.URL) != ""
	hasCM := src.ConfigMapRef != nil

	configured := 0
	if hasPreset {
		configured++
	}
	if hasURL {
		configured++
	}
	if hasCM {
		configured++
	}
	if configured == 0 {
		return SyncResult{}, errors.New("blocklist: source must specify one of preset, url, or configMapRef")
	}
	if configured > 1 {
		return SyncResult{}, errors.New("blocklist: source must specify only one of preset, url, or configMapRef")
	}

	key := SourceKey(src)

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if hasCM {
		return s.syncConfigMap(reqCtx, key, src.ConfigMapRef, maxCIDRs)
	}

	var targetURL string
	if hasPreset {
		u, ok := PresetURL(src.Preset)
		if !ok {
			return SyncResult{}, fmt.Errorf("blocklist: unknown preset %q", src.Preset)
		}
		targetURL = u
	} else {
		targetURL = strings.TrimSpace(src.URL)
		parsed, err := url.Parse(targetURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return SyncResult{}, fmt.Errorf("blocklist: invalid HTTP(S) URL %q", src.URL)
		}
	}

	return s.syncHTTP(reqCtx, key, targetURL, src.Headers, maxCIDRs)
}

func (s *Syncer) syncHTTP(ctx context.Context, key, targetURL string, headers map[string]string, maxCIDRs int) (SyncResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return SyncResult{}, fmt.Errorf("blocklist %q: creating request: %w", key, err)
	}

	req.Header.Set("User-Agent", defaultUserAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	s.mu.RLock()
	cached, hasCached := s.cache[key]
	s.mu.RUnlock()

	if hasCached && cached.maxCIDRs == maxCIDRs {
		if cached.etag != "" && req.Header.Get("If-None-Match") == "" {
			req.Header.Set("If-None-Match", cached.etag)
		}
		if cached.lastModified != "" && req.Header.Get("If-Modified-Since") == "" {
			req.Header.Set("If-Modified-Since", cached.lastModified)
		}
	}

	resp, err := s.client().Do(req)
	if err != nil {
		return SyncResult{}, fmt.Errorf("blocklist %q: fetching %s: %w", key, targetURL, err)
	}
	defer resp.Body.Close()

	now := s.currentTime()

	if resp.StatusCode == http.StatusNotModified {
		s.mu.Lock()
		entry, ok := s.cache[key]
		if ok {
			if etag := resp.Header.Get("ETag"); etag != "" {
				entry.etag = etag
			}
			if lm := resp.Header.Get("Last-Modified"); lm != "" {
				entry.lastModified = lm
			}
			entry.fetchedAt = now
			s.cache[key] = entry
		}
		s.mu.Unlock()

		return SyncResult{
			CIDRs:        slices.Clone(entry.cidrs),
			NotModified:  true,
			Truncated:    entry.truncated,
			InvalidLines: entry.invalidLines,
			ETag:         entry.etag,
			LastModified: entry.lastModified,
			FetchedAt:    now,
		}, nil
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return SyncResult{}, fmt.Errorf("blocklist %q: unexpected HTTP status %d from %s", key, resp.StatusCode, targetURL)
	}

	maxBytes := s.limitBytes()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return SyncResult{}, fmt.Errorf("blocklist %q: reading response body: %w", key, err)
	}
	if int64(len(data)) > maxBytes {
		return SyncResult{}, fmt.Errorf("blocklist %q: %w (%d bytes)", key, ErrBodyTooLarge, maxBytes)
	}

	cidrs, truncated, invalidLines, err := ParseCIDRList(bytes.NewReader(data), maxCIDRs)
	if err != nil {
		return SyncResult{}, fmt.Errorf("blocklist %q: %w", key, err)
	}

	etag := resp.Header.Get("ETag")
	lastModified := resp.Header.Get("Last-Modified")

	s.mu.Lock()
	if s.cache == nil {
		s.cache = make(map[string]cachedEntry)
	}
	s.cache[key] = cachedEntry{
		cidrs:        slices.Clone(cidrs),
		truncated:    truncated,
		invalidLines: invalidLines,
		maxCIDRs:     maxCIDRs,
		etag:         etag,
		lastModified: lastModified,
		fetchedAt:    now,
	}
	s.mu.Unlock()

	return SyncResult{
		CIDRs:        cidrs,
		NotModified:  false,
		Truncated:    truncated,
		InvalidLines: invalidLines,
		ETag:         etag,
		LastModified: lastModified,
		FetchedAt:    now,
	}, nil
}

func (s *Syncer) syncConfigMap(ctx context.Context, key string, ref *ConfigMapRef, maxCIDRs int) (SyncResult, error) {
	if s.reader == nil {
		return SyncResult{}, fmt.Errorf("blocklist %q: kubernetes reader is required for ConfigMapRef", key)
	}
	ns := strings.TrimSpace(ref.Namespace)
	name := strings.TrimSpace(ref.Name)
	dataKey := strings.TrimSpace(ref.Key)
	if ns == "" || name == "" || dataKey == "" {
		return SyncResult{}, fmt.Errorf("blocklist %q: configMapRef requires namespace, name, and key", key)
	}

	var cm corev1.ConfigMap
	if err := s.reader.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &cm); err != nil {
		return SyncResult{}, fmt.Errorf("blocklist %q: fetching ConfigMap %s/%s: %w", key, ns, name, err)
	}

	var payload []byte
	if strVal, ok := cm.Data[dataKey]; ok {
		payload = []byte(strVal)
	} else if binVal, ok := cm.BinaryData[dataKey]; ok {
		payload = binVal
	} else {
		return SyncResult{}, fmt.Errorf("blocklist %q: key %q not found in ConfigMap %s/%s", key, dataKey, ns, name)
	}

	maxBytes := s.limitBytes()
	if int64(len(payload)) > maxBytes {
		return SyncResult{}, fmt.Errorf("blocklist %q: %w (%d bytes)", key, ErrBodyTooLarge, maxBytes)
	}

	cidrs, truncated, invalidLines, err := ParseCIDRList(bytes.NewReader(payload), maxCIDRs)
	if err != nil {
		return SyncResult{}, fmt.Errorf("blocklist %q: %w", key, err)
	}

	now := s.currentTime()

	s.mu.Lock()
	if s.cache == nil {
		s.cache = make(map[string]cachedEntry)
	}
	s.cache[key] = cachedEntry{
		cidrs:        slices.Clone(cidrs),
		truncated:    truncated,
		invalidLines: invalidLines,
		maxCIDRs:     maxCIDRs,
		fetchedAt:    now,
	}
	s.mu.Unlock()

	return SyncResult{
		CIDRs:        cidrs,
		NotModified:  false,
		Truncated:    truncated,
		InvalidLines: invalidLines,
		FetchedAt:    now,
	}, nil
}

// SyncAll syncs all configured sources, merges and deduplicates their CIDRs in
// deterministic sorted order, and enforces globalMaxCIDRs when > 0.
// Individual source errors are collected in errs without aborting other sources.
func (s *Syncer) SyncAll(ctx context.Context, sources []SourceConfig, globalMaxCIDRs int) (cidrs []string, truncated bool, errs []error) {
	seen := make(map[string]struct{})

	for _, src := range sources {
		res, err := s.Sync(ctx, src)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if res.Truncated {
			truncated = true
		}
		for _, c := range res.CIDRs {
			if _, dup := seen[c]; dup {
				continue
			}
			seen[c] = struct{}{}
			cidrs = append(cidrs, c)
		}
	}

	slices.Sort(cidrs)

	if globalMaxCIDRs > 0 && len(cidrs) > globalMaxCIDRs {
		cidrs = cidrs[:globalMaxCIDRs]
		truncated = true
	}

	return cidrs, truncated, errs
}

// Forget removes cached state (ETag, Last-Modified, and CIDRs) for sourceKey.
func (s *Syncer) Forget(sourceKey string) {
	s.mu.Lock()
	delete(s.cache, sourceKey)
	s.mu.Unlock()
}
