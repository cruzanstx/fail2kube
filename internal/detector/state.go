package detector

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	// OffenseSnapshotVersion is the current schema version for serialized OffenseSnapshot payloads.
	OffenseSnapshotVersion = 1

	// DefaultMaxOffenseEntries bounds the number of OffenseRecords persisted in a ConfigMap snapshot
	// so serialized payloads remain compact and well under Kubernetes' 1 MiB object limit.
	DefaultMaxOffenseEntries = 5000

	// DefaultMaxBanHistory is the default maximum number of entries retained in a BanPolicy's ban history.
	DefaultMaxBanHistory = 20
)

// OffenseRecord captures persisted repeat-offense state for a single normalized IP or CIDR.
type OffenseRecord struct {
	IP          string    `json:"ip"`
	Count       int32     `json:"count"`
	LastOffense time.Time `json:"lastOffense"`
	ExpiresAt   time.Time `json:"expiresAt,omitempty"`
}

// OffenseSnapshot is the versioned JSON envelope persisted to a ConfigMap for restart-resilient
// recidive and bantime.increment offense tracking.
type OffenseSnapshot struct {
	Version   int             `json:"version"`
	UpdatedAt time.Time       `json:"updatedAt"`
	Records   []OffenseRecord `json:"records"`
}

// OffenseStateCodec encodes and decodes OffenseSnapshot payloads using configured retention bounds.
type OffenseStateCodec struct {
	RecidiveWindow time.Duration
	MaxEntries     int
}

// Marshal serializes records into a compact, deterministic OffenseSnapshot JSON payload.
func (c OffenseStateCodec) Marshal(records map[string]OffenseRecord, now time.Time) ([]byte, error) {
	return MarshalOffenseSnapshot(records, now, c.RecidiveWindow, c.MaxEntries)
}

// Unmarshal parses an OffenseSnapshot JSON payload, dropping expired records and normalizing IPs.
func (c OffenseStateCodec) Unmarshal(data []byte, now time.Time) (map[string]OffenseRecord, error) {
	return UnmarshalOffenseSnapshot(data, now, c.RecidiveWindow)
}

// MarshalOffenseSnapshot prunes expired offense records, caps the result to maxEntries (defaulting to
// DefaultMaxOffenseEntries) by keeping the most recent LastOffense entries, and serializes a
// versioned OffenseSnapshot with records sorted deterministically by normalized IP/CIDR.
func MarshalOffenseSnapshot(
	records map[string]OffenseRecord,
	now time.Time,
	recidiveWindow time.Duration,
	maxEntries int,
) ([]byte, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if maxEntries <= 0 {
		maxEntries = DefaultMaxOffenseEntries
	}

	deduped := make(map[string]OffenseRecord, len(records))
	for k, rec := range records {
		rawIP := rec.IP
		if strings.TrimSpace(rawIP) == "" {
			rawIP = k
		}
		cidr, err := normalizeOffenseCIDR(rawIP)
		if err != nil {
			continue
		}
		if isOffenseExpired(rec.LastOffense, now, recidiveWindow) {
			continue
		}
		normalized := normalizeOffenseRecord(cidr, rec)
		if cur, exists := deduped[cidr]; exists {
			deduped[cidr] = mergeOffenseRecord(cur, normalized)
		} else {
			deduped[cidr] = normalized
		}
	}

	list := make([]OffenseRecord, 0, len(deduped))
	for _, rec := range deduped {
		list = append(list, rec)
	}

	if len(list) > maxEntries {
		sort.Slice(list, func(i, j int) bool {
			if !list[i].LastOffense.Equal(list[j].LastOffense) {
				return list[i].LastOffense.After(list[j].LastOffense)
			}
			if list[i].Count != list[j].Count {
				return list[i].Count > list[j].Count
			}
			return list[i].IP < list[j].IP
		})
		list = list[:maxEntries]
	}

	sort.Slice(list, func(i, j int) bool {
		return list[i].IP < list[j].IP
	})

	snap := OffenseSnapshot{
		Version:   OffenseSnapshotVersion,
		UpdatedAt: now,
		Records:   list,
	}
	return json.Marshal(snap)
}

// UnmarshalOffenseSnapshot parses a JSON-encoded OffenseSnapshot, drops records outside
// recidiveWindow relative to now, normalizes IPs to canonical CIDR form, and returns a clean map
// ready to hydrate SlidingWindow or RecidiveTracker state.
func UnmarshalOffenseSnapshot(
	data []byte,
	now time.Time,
	recidiveWindow time.Duration,
) (map[string]OffenseRecord, error) {
	result := make(map[string]OffenseRecord)
	if len(bytes.TrimSpace(data)) == 0 {
		return result, nil
	}

	var snap OffenseSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, fmt.Errorf("unmarshal offense snapshot: %w", err)
	}
	if snap.Version != OffenseSnapshotVersion && (snap.Version != 0 || len(snap.Records) > 0) {
		return nil, fmt.Errorf("unsupported offense snapshot version %d", snap.Version)
	}

	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	for _, rec := range snap.Records {
		cidr, err := normalizeOffenseCIDR(rec.IP)
		if err != nil {
			continue
		}
		if isOffenseExpired(rec.LastOffense, now, recidiveWindow) {
			continue
		}
		normalized := normalizeOffenseRecord(cidr, rec)
		if cur, exists := result[cidr]; exists {
			result[cidr] = mergeOffenseRecord(cur, normalized)
		} else {
			result[cidr] = normalized
		}
	}

	return result, nil
}

// MergeActiveBannedIPs returns a new map combining existing offense records with active BannedIP
// records, keeping the higher Count and newer LastOffense/ExpiresAt for any overlapping IP/CIDR.
// The existing map is never mutated.
func MergeActiveBannedIPs(
	existing map[string]OffenseRecord,
	bans []OffenseRecord,
) map[string]OffenseRecord {
	merged := make(map[string]OffenseRecord, len(existing)+len(bans))

	for k, rec := range existing {
		rawIP := rec.IP
		if strings.TrimSpace(rawIP) == "" {
			rawIP = k
		}
		cidr, err := normalizeOffenseCIDR(rawIP)
		if err != nil {
			continue
		}
		normalized := normalizeOffenseRecord(cidr, rec)
		if cur, exists := merged[cidr]; exists {
			merged[cidr] = mergeOffenseRecord(cur, normalized)
		} else {
			merged[cidr] = normalized
		}
	}

	for _, rec := range bans {
		cidr, err := normalizeOffenseCIDR(rec.IP)
		if err != nil {
			continue
		}
		normalized := normalizeOffenseRecord(cidr, rec)
		if normalized.Count < 1 {
			normalized.Count = 1
		}
		if cur, exists := merged[cidr]; exists {
			merged[cidr] = mergeOffenseRecord(cur, normalized)
		} else {
			merged[cidr] = normalized
		}
	}

	return merged
}

// BanHistoryEntry records a single ban lifecycle event in a BanPolicy's bounded history ring buffer.
type BanHistoryEntry struct {
	IP           string     `json:"ip"`
	Source       string     `json:"source,omitempty"`
	Country      string     `json:"country,omitempty"`
	OffenseCount int32      `json:"offenseCount,omitempty"`
	BannedAt     time.Time  `json:"bannedAt"`
	ExpiresAt    *time.Time `json:"expiresAt,omitempty"`
	UnbannedAt   *time.Time `json:"unbannedAt,omitempty"`
	Reason       string     `json:"reason,omitempty"`
}

// AppendBanHistory is an alias for UpsertBanHistory.
func AppendBanHistory(
	existing []BanHistoryEntry,
	entry BanHistoryEntry,
	maxEntries int,
) ([]BanHistoryEntry, bool) {
	return UpsertBanHistory(existing, entry, maxEntries)
}

// UpsertBanHistory maintains a newest-first bounded slice of BanHistoryEntry of length <= maxEntries
// (defaulting to DefaultMaxBanHistory when maxEntries <= 0).
//
// If an entry with the same (IP, BannedAt) already exists, it is updated idempotently in place
// (preserving existing non-empty fields when omitted in the update). Otherwise the new entry is
// inserted in newest-first order and the slice is truncated to maxEntries.
//
// Returns (result, changed). When changed is false, callers can skip no-op status writes.
// The existing slice is never mutated in place.
func UpsertBanHistory(
	existing []BanHistoryEntry,
	entry BanHistoryEntry,
	maxEntries int,
) ([]BanHistoryEntry, bool) {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxBanHistory
	}

	entry.IP = strings.TrimSpace(entry.IP)
	if entry.IP == "" {
		return existing, false
	}

	candidate := make([]BanHistoryEntry, 0, len(existing)+1)
	matchedIdx := -1
	for i, cur := range existing {
		cloned := cloneBanHistoryEntry(cur)
		if matchedIdx == -1 && cur.IP == entry.IP && cur.BannedAt.Equal(entry.BannedAt) {
			matchedIdx = i
			cloned = mergeBanHistoryEntry(cloned, entry)
		}
		candidate = append(candidate, cloned)
	}

	if matchedIdx == -1 {
		// Prepend new entry so stable sort keeps the newer insert first on identical BannedAt.
		newEntry := cloneBanHistoryEntry(entry)
		candidate = append([]BanHistoryEntry{newEntry}, candidate...)
	}

	sort.SliceStable(candidate, func(i, j int) bool {
		return candidate[i].BannedAt.After(candidate[j].BannedAt)
	})

	if len(candidate) > maxEntries {
		candidate = candidate[:maxEntries]
	}

	if banHistorySlicesEqual(existing, candidate) {
		return existing, false
	}

	// Copy to a right-sized slice so the returned slice holds no excess backing capacity.
	out := make([]BanHistoryEntry, len(candidate))
	copy(out, candidate)
	return out, true
}

func normalizeOffenseCIDR(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("empty IP")
	}
	prefix, err := parseCanonicalPrefix(trimmed)
	if err != nil {
		return "", err
	}
	return prefix.String(), nil
}

func isOffenseExpired(lastOffense, now time.Time, recidiveWindow time.Duration) bool {
	if recidiveWindow <= 0 {
		return false
	}
	return now.Sub(lastOffense) > recidiveWindow
}

func normalizeOffenseRecord(cidr string, rec OffenseRecord) OffenseRecord {
	out := OffenseRecord{
		IP:    cidr,
		Count: rec.Count,
	}
	if !rec.LastOffense.IsZero() {
		out.LastOffense = rec.LastOffense.UTC()
	}
	if !rec.ExpiresAt.IsZero() {
		out.ExpiresAt = rec.ExpiresAt.UTC()
	}
	return out
}

func mergeOffenseRecord(a, b OffenseRecord) OffenseRecord {
	out := a
	if b.Count > out.Count {
		out.Count = b.Count
	}
	if b.LastOffense.After(out.LastOffense) {
		out.LastOffense = b.LastOffense
	}
	if b.ExpiresAt.After(out.ExpiresAt) {
		out.ExpiresAt = b.ExpiresAt
	}
	return out
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	cp := *t
	return &cp
}

func cloneBanHistoryEntry(e BanHistoryEntry) BanHistoryEntry {
	return BanHistoryEntry{
		IP:           e.IP,
		Source:       e.Source,
		Country:      e.Country,
		OffenseCount: e.OffenseCount,
		BannedAt:     e.BannedAt,
		ExpiresAt:    cloneTimePtr(e.ExpiresAt),
		UnbannedAt:   cloneTimePtr(e.UnbannedAt),
		Reason:       e.Reason,
	}
}

func mergeBanHistoryEntry(cur, upd BanHistoryEntry) BanHistoryEntry {
	out := cur
	if upd.Source != "" {
		out.Source = upd.Source
	}
	if upd.Country != "" {
		out.Country = upd.Country
	}
	if upd.OffenseCount > 0 {
		out.OffenseCount = upd.OffenseCount
	}
	if upd.ExpiresAt != nil {
		out.ExpiresAt = cloneTimePtr(upd.ExpiresAt)
	}
	if upd.UnbannedAt != nil {
		out.UnbannedAt = cloneTimePtr(upd.UnbannedAt)
	}
	if upd.Reason != "" {
		out.Reason = upd.Reason
	}
	return out
}

func timePtrEqual(a, b *time.Time) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.Equal(*b)
}

func banHistoryEntryEqual(a, b BanHistoryEntry) bool {
	return a.IP == b.IP &&
		a.Source == b.Source &&
		a.Country == b.Country &&
		a.OffenseCount == b.OffenseCount &&
		a.BannedAt.Equal(b.BannedAt) &&
		timePtrEqual(a.ExpiresAt, b.ExpiresAt) &&
		timePtrEqual(a.UnbannedAt, b.UnbannedAt) &&
		a.Reason == b.Reason
}

func banHistorySlicesEqual(a, b []BanHistoryEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !banHistoryEntryEqual(a[i], b[i]) {
			return false
		}
	}
	return true
}
