package detector

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
)

// RecidiveConfig configures a cross-jail RecidiveTracker that escalates repeat offenders
// banned across one or more source BanPolicies within FindTime.
type RecidiveConfig struct {
	// RecidivePolicyNamespace and RecidivePolicyName identify the recidive BanPolicy itself.
	// Events emitted by this policy are always ignored to prevent self-triggering loops.
	RecidivePolicyNamespace string
	RecidivePolicyName      string

	// SourcePolicies optionally restricts tracking to specific policies ("policyName" or "namespace/policyName").
	// When empty, all policies except self and ExcludePolicies are tracked.
	SourcePolicies []string

	// ExcludePolicies optionally excludes specific policies ("policyName" or "namespace/policyName").
	ExcludePolicies []string

	// IgnoreManualBans skips BanEvents with Source == "manual" when true.
	// Callers should default this to true so operator-created bans do not trigger automated escalation
	// unless explicitly opted in.
	IgnoreManualBans bool

	// MaxRetry is the number of distinct ban events within FindTime required to trigger recidive escalation.
	MaxRetry int32

	// FindTime is the sliding lookback window for counting repeat bans and deduplicating event UIDs.
	FindTime time.Duration

	// Allowlist contains IPs or CIDRs that must never be escalated by the recidive tracker.
	Allowlist []string
}

// BanEvent represents a BannedIP creation/reconcile event observed from a source BanPolicy jail.
type BanEvent struct {
	// UID uniquely identifies the BannedIP object (e.g. metadata.uid) so repeated reconciles
	// of the same BannedIP are idempotently deduplicated within FindTime.
	UID        string
	Namespace  string
	PolicyName string
	IP         string
	Source     string
	Timestamp  time.Time
}

type policyFilter struct {
	names      map[string]struct{}
	namespaced map[string]struct{}
}

func newPolicyFilter(entries []string) policyFilter {
	f := policyFilter{
		names:      make(map[string]struct{}),
		namespaced: make(map[string]struct{}),
	}
	for _, raw := range entries {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if ns, name, hasSlash := strings.Cut(trimmed, "/"); hasSlash {
			ns = strings.TrimSpace(ns)
			name = strings.TrimSpace(name)
			if ns != "" && name != "" {
				f.namespaced[ns+"/"+name] = struct{}{}
			}
			continue
		}
		f.names[trimmed] = struct{}{}
	}
	return f
}

func (f policyFilter) empty() bool {
	return len(f.names) == 0 && len(f.namespaced) == 0
}

func (f policyFilter) matches(namespace, policyName string) bool {
	if policyName == "" {
		return false
	}
	if _, ok := f.names[policyName]; ok {
		return true
	}
	if namespace != "" {
		if _, ok := f.namespaced[namespace+"/"+policyName]; ok {
			return true
		}
	}
	return false
}

// RecidiveTracker aggregates BannedIP events across multiple BanPolicy jails and triggers
// escalation when a normalized IP/CIDR reaches MaxRetry distinct bans within FindTime.
type RecidiveTracker struct {
	mu               sync.Mutex
	selfNamespace    string
	selfName         string
	sourcePolicies   policyFilter
	excludePolicies  policyFilter
	ignoreManualBans bool
	maxRetry         int
	findTime         time.Duration
	allowlist        []netip.Prefix

	strikes  map[string][]time.Time
	seenUIDs map[string]time.Time
	ops      int
}

// NewRecidiveTracker validates cfg and returns a thread-safe cross-jail RecidiveTracker.
func NewRecidiveTracker(cfg RecidiveConfig) (*RecidiveTracker, error) {
	if cfg.MaxRetry < 1 {
		return nil, fmt.Errorf("maxRetry must be >= 1, got %d", cfg.MaxRetry)
	}
	if cfg.FindTime <= 0 {
		return nil, fmt.Errorf("findTime must be > 0, got %s", cfg.FindTime)
	}

	prefixes := make([]netip.Prefix, 0, len(cfg.Allowlist))
	for _, entry := range cfg.Allowlist {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		p, err := parseCanonicalPrefix(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid allowlist IP or CIDR %q: %w", entry, err)
		}
		prefixes = append(prefixes, p)
	}

	return &RecidiveTracker{
		selfNamespace:    strings.TrimSpace(cfg.RecidivePolicyNamespace),
		selfName:         strings.TrimSpace(cfg.RecidivePolicyName),
		sourcePolicies:   newPolicyFilter(cfg.SourcePolicies),
		excludePolicies:  newPolicyFilter(cfg.ExcludePolicies),
		ignoreManualBans: cfg.IgnoreManualBans,
		maxRetry:         int(cfg.MaxRetry),
		findTime:         cfg.FindTime,
		allowlist:        prefixes,
		strikes:          make(map[string][]time.Time),
		seenUIDs:         make(map[string]time.Time),
	}, nil
}

// IsAllowlisted reports whether ipOrCIDR overlaps any configured allowlist IP or CIDR.
func (t *RecidiveTracker) IsAllowlisted(ipOrCIDR string) bool {
	p, err := parseCanonicalPrefix(strings.TrimSpace(ipOrCIDR))
	if err != nil {
		return false
	}
	return t.isPrefixAllowlisted(p)
}

func (t *RecidiveTracker) isPrefixAllowlisted(p netip.Prefix) bool {
	for _, allowed := range t.allowlist {
		if allowed.Overlaps(p) {
			return true
		}
	}
	return false
}

func (t *RecidiveTracker) isSelfPolicy(namespace, policyName string) bool {
	if t.selfName == "" || policyName != t.selfName {
		return false
	}
	if t.selfNamespace == "" {
		return true
	}
	return namespace == t.selfNamespace
}

// RecordBan processes a BannedIP event from a source jail.
// It returns triggered=true when the normalized IP/CIDR reaches MaxRetry distinct bans within FindTime,
// resetting the IP's active strike window while retaining seen UIDs for FindTime to prevent re-triggering.
func (t *RecidiveTracker) RecordBan(ev BanEvent) (triggered bool, count int, normalizedCIDR string) {
	ns := strings.TrimSpace(ev.Namespace)
	pol := strings.TrimSpace(ev.PolicyName)

	// Always ignore events from the recidive policy itself to prevent self-triggering loops.
	if t.isSelfPolicy(ns, pol) {
		return false, 0, ""
	}
	if t.excludePolicies.matches(ns, pol) {
		return false, 0, ""
	}
	if !t.sourcePolicies.empty() && !t.sourcePolicies.matches(ns, pol) {
		return false, 0, ""
	}
	if t.ignoreManualBans && strings.EqualFold(strings.TrimSpace(ev.Source), v1alpha1.BanSourceManual) {
		return false, 0, ""
	}

	prefix, err := parseCanonicalPrefix(strings.TrimSpace(ev.IP))
	if err != nil {
		return false, 0, ""
	}
	if t.isPrefixAllowlisted(prefix) {
		return false, 0, ""
	}
	cidr := prefix.String()

	now := ev.Timestamp
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := now.Add(-t.findTime)

	t.mu.Lock()
	defer t.mu.Unlock()

	t.ops++
	if t.ops%pruneIntervalOps == 0 {
		t.pruneLocked(cutoff)
	}

	if ev.UID != "" {
		if seenAt, exists := t.seenUIDs[ev.UID]; exists && seenAt.After(cutoff) {
			active := t.pruneStrikesForKeyLocked(cidr, cutoff)
			return false, len(active), cidr
		}
		t.seenUIDs[ev.UID] = now
	}

	recent := t.pruneStrikesForKeyLocked(cidr, cutoff)
	recent = append(recent, now)

	if len(recent) >= t.maxRetry {
		delete(t.strikes, cidr)
		return true, len(recent), cidr
	}

	t.strikes[cidr] = recent
	return false, len(recent), cidr
}

// Prune removes expired strike timestamps and seen event UIDs outside FindTime relative to now.
func (t *RecidiveTracker) Prune(now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := now.Add(-t.findTime)

	t.mu.Lock()
	defer t.mu.Unlock()

	t.pruneLocked(cutoff)
}

func (t *RecidiveTracker) pruneStrikesForKeyLocked(cidr string, cutoff time.Time) []time.Time {
	timestamps := t.strikes[cidr]
	if len(timestamps) == 0 {
		return nil
	}
	kept := timestamps[:0]
	for _, ts := range timestamps {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(t.strikes, cidr)
		return nil
	}
	t.strikes[cidr] = kept
	return kept
}

func (t *RecidiveTracker) pruneLocked(cutoff time.Time) {
	for cidr := range t.strikes {
		t.pruneStrikesForKeyLocked(cidr, cutoff)
	}
	for uid, ts := range t.seenUIDs {
		if !ts.After(cutoff) {
			delete(t.seenUIDs, uid)
		}
	}
}

func parseCanonicalPrefix(raw string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(raw); err == nil {
		masked := p.Masked()
		addr := masked.Addr().Unmap()
		bits := masked.Bits()
		if p.Addr().Is4In6() && bits >= 96 {
			bits -= 96
		}
		return netip.PrefixFrom(addr, bits).Masked(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	bits := 32
	if addr.Is6() {
		bits = 128
	}
	return netip.PrefixFrom(addr, bits), nil
}
