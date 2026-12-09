package detector

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestOffenseSnapshotRoundTripAndDeterminism(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	exp := now.Add(2 * time.Hour)

	input := map[string]OffenseRecord{
		"203.0.113.10": {
			IP:          "203.0.113.10",
			Count:       3,
			LastOffense: now.Add(-10 * time.Minute),
			ExpiresAt:   exp,
		},
		"::ffff:198.51.100.7": {
			IP:          "::ffff:198.51.100.7",
			Count:       2,
			LastOffense: now.Add(-30 * time.Minute),
		},
		"2001:db8::1": {
			IP:          "2001:db8::1",
			Count:       4,
			LastOffense: now.Add(-5 * time.Minute),
		},
		"192.0.2.5/24": {
			IP:          "192.0.2.5/24",
			Count:       1,
			LastOffense: now.Add(-1 * time.Hour),
		},
	}

	data1, err := MarshalOffenseSnapshot(input, now, 24*time.Hour, 0)
	if err != nil {
		t.Fatalf("MarshalOffenseSnapshot returned error: %v", err)
	}
	data2, err := MarshalOffenseSnapshot(input, now, 24*time.Hour, 0)
	if err != nil {
		t.Fatalf("second MarshalOffenseSnapshot returned error: %v", err)
	}
	if !bytes.Equal(data1, data2) {
		t.Fatalf("expected deterministic JSON output:\nfirst:  %s\nsecond: %s", data1, data2)
	}

	var snap OffenseSnapshot
	if err := json.Unmarshal(data1, &snap); err != nil {
		t.Fatalf("failed to decode raw snapshot JSON: %v", err)
	}
	if snap.Version != OffenseSnapshotVersion {
		t.Fatalf("expected Version=%d, got %d", OffenseSnapshotVersion, snap.Version)
	}
	if !snap.UpdatedAt.Equal(now) {
		t.Fatalf("expected UpdatedAt=%v, got %v", now, snap.UpdatedAt)
	}
	if len(snap.Records) != 4 {
		t.Fatalf("expected 4 records, got %d", len(snap.Records))
	}

	wantOrder := []string{
		"192.0.2.0/24",
		"198.51.100.7/32",
		"2001:db8::1/128",
		"203.0.113.10/32",
	}
	for i, wantIP := range wantOrder {
		if snap.Records[i].IP != wantIP {
			t.Fatalf("record[%d].IP = %q, want %q", i, snap.Records[i].IP, wantIP)
		}
	}

	got, err := UnmarshalOffenseSnapshot(data1, now.Add(5*time.Minute), 24*time.Hour)
	if err != nil {
		t.Fatalf("UnmarshalOffenseSnapshot returned error: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("expected 4 hydrated records, got %d", len(got))
	}
	rec := got["203.0.113.10/32"]
	if rec.Count != 3 || !rec.LastOffense.Equal(now.Add(-10*time.Minute)) || !rec.ExpiresAt.Equal(exp) {
		t.Fatalf("unexpected round-tripped record: %+v", rec)
	}
}

func TestOffenseSnapshotExpiryPruning(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	window := 2 * time.Hour

	records := map[string]OffenseRecord{
		"198.51.100.1": {
			IP:          "198.51.100.1",
			Count:       2,
			LastOffense: now.Add(-2*time.Hour - time.Second), // expired
		},
		"198.51.100.2": {
			IP:          "198.51.100.2",
			Count:       3,
			LastOffense: now.Add(-2 * time.Hour), // exact boundary -> kept
		},
		"198.51.100.3": {
			IP:          "198.51.100.3",
			Count:       1,
			LastOffense: now.Add(-30 * time.Minute), // fresh -> kept
		},
	}

	data, err := MarshalOffenseSnapshot(records, now, window, 100)
	if err != nil {
		t.Fatalf("MarshalOffenseSnapshot error: %v", err)
	}

	got, err := UnmarshalOffenseSnapshot(data, now, window)
	if err != nil {
		t.Fatalf("UnmarshalOffenseSnapshot error: %v", err)
	}
	if _, exists := got["198.51.100.1/32"]; exists {
		t.Fatalf("expected expired IP 198.51.100.1/32 to be pruned on marshal")
	}
	if _, exists := got["198.51.100.2/32"]; !exists {
		t.Fatalf("expected boundary IP 198.51.100.2/32 to be kept")
	}
	if _, exists := got["198.51.100.3/32"]; !exists {
		t.Fatalf("expected fresh IP 198.51.100.3/32 to be kept")
	}

	// Advancing time during unmarshal drops records that aged past the window.
	later, err := UnmarshalOffenseSnapshot(data, now.Add(time.Hour), window)
	if err != nil {
		t.Fatalf("UnmarshalOffenseSnapshot(later) error: %v", err)
	}
	if len(later) != 1 {
		t.Fatalf("expected 1 surviving record after advancing time, got %d: %+v", len(later), later)
	}
	if _, exists := later["198.51.100.3/32"]; !exists {
		t.Fatalf("expected 198.51.100.3/32 to survive")
	}
}

func TestMarshalOffenseSnapshotMaxEntriesEviction(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	records := map[string]OffenseRecord{
		"198.51.100.1": {IP: "198.51.100.1", Count: 5, LastOffense: now.Add(-50 * time.Minute)}, // oldest -> evicted
		"198.51.100.2": {IP: "198.51.100.2", Count: 1, LastOffense: now.Add(-10 * time.Minute)}, // newest -> kept
		"198.51.100.3": {IP: "198.51.100.3", Count: 2, LastOffense: now.Add(-20 * time.Minute)}, // 2nd newest -> kept
		"198.51.100.4": {IP: "198.51.100.4", Count: 4, LastOffense: now.Add(-40 * time.Minute)}, // 2nd oldest -> evicted
		"198.51.100.5": {IP: "198.51.100.5", Count: 3, LastOffense: now.Add(-30 * time.Minute)}, // 3rd newest -> kept
	}

	data, err := MarshalOffenseSnapshot(records, now, 24*time.Hour, 3)
	if err != nil {
		t.Fatalf("MarshalOffenseSnapshot error: %v", err)
	}

	var snap OffenseSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		t.Fatalf("unmarshal raw JSON error: %v", err)
	}
	if len(snap.Records) != 3 {
		t.Fatalf("expected 3 records after cap eviction, got %d", len(snap.Records))
	}

	// Kept entries must be the 3 most recent, sorted deterministically by IP.
	want := []string{"198.51.100.2/32", "198.51.100.3/32", "198.51.100.5/32"}
	for i, ip := range want {
		if snap.Records[i].IP != ip {
			t.Fatalf("snap.Records[%d].IP = %q, want %q", i, snap.Records[i].IP, ip)
		}
	}
}

func TestUnmarshalOffenseSnapshotErrorsAndEdgeCases(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	if _, err := UnmarshalOffenseSnapshot([]byte("{corrupt-json"), now, time.Hour); err == nil {
		t.Fatalf("expected error for corrupt JSON, got nil")
	}

	if _, err := UnmarshalOffenseSnapshot([]byte(`{"version":99,"records":[]}`), now, time.Hour); err == nil {
		t.Fatalf("expected error for unsupported version, got nil")
	}

	empty, err := UnmarshalOffenseSnapshot([]byte("   "), now, time.Hour)
	if err != nil {
		t.Fatalf("expected nil error for empty payload, got %v", err)
	}
	if empty == nil || len(empty) != 0 {
		t.Fatalf("expected empty non-nil map for blank payload, got %#v", empty)
	}

	// Duplicate normalized IPs and invalid IP in payload.
	raw := `{
		"version": 1,
		"updatedAt": "2026-06-15T12:00:00Z",
		"records": [
			{"ip": "not-an-ip", "count": 5, "lastOffense": "2026-06-15T11:55:00Z"},
			{"ip": "203.0.113.9", "count": 2, "lastOffense": "2026-06-15T11:50:00Z"},
			{"ip": "::ffff:203.0.113.9", "count": 4, "lastOffense": "2026-06-15T11:58:00Z"}
		]
	}`
	got, err := UnmarshalOffenseSnapshot([]byte(raw), now, time.Hour)
	if err != nil {
		t.Fatalf("UnmarshalOffenseSnapshot error: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 normalized record, got %d: %+v", len(got), got)
	}
	rec := got["203.0.113.9/32"]
	if rec.Count != 4 || !rec.LastOffense.Equal(time.Date(2026, 6, 15, 11, 58, 0, 0, time.UTC)) {
		t.Fatalf("unexpected merged record: %+v", rec)
	}
}

func TestOffenseStateCodec(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	codec := OffenseStateCodec{
		RecidiveWindow: time.Hour,
		MaxEntries:     10,
	}

	in := map[string]OffenseRecord{
		"198.51.100.42": {IP: "198.51.100.42", Count: 3, LastOffense: now.Add(-5 * time.Minute)},
	}
	data, err := codec.Marshal(in, now)
	if err != nil {
		t.Fatalf("codec.Marshal error: %v", err)
	}
	out, err := codec.Unmarshal(data, now)
	if err != nil {
		t.Fatalf("codec.Unmarshal error: %v", err)
	}
	if len(out) != 1 || out["198.51.100.42/32"].Count != 3 {
		t.Fatalf("unexpected codec round-trip output: %+v", out)
	}
}

func TestMergeActiveBannedIPs(t *testing.T) {
	base := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	existing := map[string]OffenseRecord{
		"203.0.113.1/32": {
			IP:          "203.0.113.1/32",
			Count:       5,
			LastOffense: base.Add(-10 * time.Minute),
			ExpiresAt:   base.Add(30 * time.Minute),
		},
		"203.0.113.2/32": {
			IP:          "203.0.113.2/32",
			Count:       2,
			LastOffense: base.Add(-20 * time.Minute),
		},
		"203.0.113.3/32": {
			IP:          "203.0.113.3/32",
			Count:       1,
			LastOffense: base.Add(-30 * time.Minute),
		},
	}

	bans := []OffenseRecord{
		{
			// Lower count than existing, but newer LastOffense & ExpiresAt -> keep count=5, newer times.
			IP:          "203.0.113.1",
			Count:       2,
			LastOffense: base.Add(-2 * time.Minute),
			ExpiresAt:   base.Add(2 * time.Hour),
		},
		{
			// Higher count than existing, older LastOffense -> keep count=4, existing newer LastOffense.
			IP:          "::ffff:203.0.113.2",
			Count:       4,
			LastOffense: base.Add(-40 * time.Minute),
		},
		{
			// Brand new active ban with zero Count -> defaults to 1.
			IP:          "198.51.100.99",
			Count:       0,
			LastOffense: base.Add(-1 * time.Minute),
		},
		{
			// Invalid IP -> ignored.
			IP:    "invalid",
			Count: 9,
		},
	}

	merged := MergeActiveBannedIPs(existing, bans)

	// Verify existing map was not mutated.
	if len(existing) != 3 {
		t.Fatalf("existing map mutated: len=%d", len(existing))
	}
	if existing["203.0.113.1/32"].LastOffense != base.Add(-10*time.Minute) {
		t.Fatalf("existing entry mutated in place")
	}

	if len(merged) != 4 {
		t.Fatalf("expected 4 merged entries, got %d: %+v", len(merged), merged)
	}

	r1 := merged["203.0.113.1/32"]
	if r1.Count != 5 || !r1.LastOffense.Equal(base.Add(-2*time.Minute)) || !r1.ExpiresAt.Equal(base.Add(2*time.Hour)) {
		t.Fatalf("unexpected conflict resolution for .1: %+v", r1)
	}

	r2 := merged["203.0.113.2/32"]
	if r2.Count != 4 || !r2.LastOffense.Equal(base.Add(-20*time.Minute)) {
		t.Fatalf("unexpected conflict resolution for .2: %+v", r2)
	}

	r3 := merged["203.0.113.3/32"]
	if r3.Count != 1 {
		t.Fatalf("expected untouched existing entry .3: %+v", r3)
	}

	r4 := merged["198.51.100.99/32"]
	if r4.Count != 1 || !r4.LastOffense.Equal(base.Add(-1*time.Minute)) {
		t.Fatalf("unexpected new active ban entry .99: %+v", r4)
	}
}

func TestUpsertBanHistoryOrderingAndIdempotency(t *testing.T) {
	t0 := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(5 * time.Minute)
	t2 := t0.Add(10 * time.Minute)
	exp1 := t1.Add(time.Hour)

	var history []BanHistoryEntry
	var changed bool

	// Insert out of chronological order: t1, then t0, then t2.
	history, changed = UpsertBanHistory(history, BanHistoryEntry{
		IP:           "198.51.100.1",
		Source:       "detected",
		Country:      "US",
		OffenseCount: 1,
		BannedAt:     t1,
		ExpiresAt:    &exp1,
		Reason:       "5 failed logins",
	}, 10)
	if !changed || len(history) != 1 {
		t.Fatalf("first insert: changed=%v len=%d", changed, len(history))
	}

	history, changed = UpsertBanHistory(history, BanHistoryEntry{
		IP:           "198.51.100.2",
		Source:       "manual",
		OffenseCount: 1,
		BannedAt:     t0,
	}, 10)
	if !changed || len(history) != 2 {
		t.Fatalf("second insert: changed=%v len=%d", changed, len(history))
	}

	history, changed = AppendBanHistory(history, BanHistoryEntry{
		IP:           "198.51.100.3",
		Source:       "recidive",
		OffenseCount: 3,
		BannedAt:     t2,
	}, 10)
	if !changed || len(history) != 3 {
		t.Fatalf("third insert: changed=%v len=%d", changed, len(history))
	}

	// Must be newest-first: t2, t1, t0.
	if history[0].IP != "198.51.100.3" || history[1].IP != "198.51.100.1" || history[2].IP != "198.51.100.2" {
		t.Fatalf("expected newest-first order [.3, .1, .2], got [%s, %s, %s]",
			history[0].IP, history[1].IP, history[2].IP)
	}

	// Re-upserting identical entry (even with non-UTC location for same instant) must be a no-op.
	est := time.FixedZone("EST", -5*3600)
	exp1InEST := exp1.In(est)
	same, changed := UpsertBanHistory(history, BanHistoryEntry{
		IP:           "198.51.100.1",
		Source:       "detected",
		Country:      "US",
		OffenseCount: 1,
		BannedAt:     t1.In(est),
		ExpiresAt:    &exp1InEST,
		Reason:       "5 failed logins",
	}, 10)
	if changed {
		t.Fatalf("expected changed=false on identical re-upsert")
	}
	if len(same) != len(history) {
		t.Fatalf("unexpected length change on no-op upsert")
	}
}

func TestUpsertBanHistoryUpdateInPlaceWithoutDuplication(t *testing.T) {
	t0 := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	exp := t0.Add(time.Hour)
	unbanned := t0.Add(45 * time.Minute)

	orig := []BanHistoryEntry{
		{
			IP:           "203.0.113.50",
			Source:       "detected",
			Country:      "DE",
			OffenseCount: 1,
			BannedAt:     t0,
			ExpiresAt:    &exp,
			Reason:       "brute force",
		},
	}

	// Update UnbannedAt with minimal fields; existing metadata must be preserved.
	updated, changed := UpsertBanHistory(orig, BanHistoryEntry{
		IP:         "203.0.113.50",
		BannedAt:   t0,
		UnbannedAt: &unbanned,
	}, 10)
	if !changed {
		t.Fatalf("expected changed=true when setting UnbannedAt")
	}
	if len(updated) != 1 {
		t.Fatalf("expected no duplicate row, got len=%d", len(updated))
	}
	if updated[0].UnbannedAt == nil || !updated[0].UnbannedAt.Equal(unbanned) {
		t.Fatalf("expected UnbannedAt=%v, got %v", unbanned, updated[0].UnbannedAt)
	}
	if updated[0].Source != "detected" || updated[0].Country != "DE" || updated[0].OffenseCount != 1 || updated[0].Reason != "brute force" {
		t.Fatalf("existing metadata was clobbered: %+v", updated[0])
	}
	// Caller slice must not have been mutated.
	if orig[0].UnbannedAt != nil {
		t.Fatalf("caller slice was mutated in place")
	}

	// Update OffenseCount in place.
	updated2, changed := UpsertBanHistory(updated, BanHistoryEntry{
		IP:           "203.0.113.50",
		BannedAt:     t0,
		OffenseCount: 2,
	}, 10)
	if !changed {
		t.Fatalf("expected changed=true when updating OffenseCount")
	}
	if len(updated2) != 1 || updated2[0].OffenseCount != 2 {
		t.Fatalf("expected single updated entry with OffenseCount=2, got %+v", updated2)
	}
	if updated[0].OffenseCount != 1 {
		t.Fatalf("previous slice was mutated in place")
	}
}

func TestUpsertBanHistoryCapTruncationAndImmutability(t *testing.T) {
	base := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	var history []BanHistoryEntry

	// Insert 5 entries with maxEntries=3.
	for i := 0; i < 5; i++ {
		var changed bool
		history, changed = UpsertBanHistory(history, BanHistoryEntry{
			IP:       "198.51.100." + string(rune('1'+i)),
			BannedAt: base.Add(time.Duration(i) * time.Minute),
		}, 3)
		if !changed {
			t.Fatalf("iteration %d: expected changed=true", i)
		}
	}

	if len(history) != 3 {
		t.Fatalf("expected length capped at 3, got %d", len(history))
	}
	if history[0].IP != "198.51.100.5" || history[1].IP != "198.51.100.4" || history[2].IP != "198.51.100.3" {
		t.Fatalf("unexpected capped entries: %+v", history)
	}

	// Inserting an entry older than the oldest kept entry is a no-op.
	_, changed := UpsertBanHistory(history, BanHistoryEntry{
		IP:       "198.51.100.0",
		BannedAt: base.Add(-time.Hour),
	}, 3)
	if changed {
		t.Fatalf("expected changed=false when inserted entry is evicted immediately by cap")
	}

	// Verify pointer isolation on ExpiresAt / UnbannedAt.
	exp := base.Add(2 * time.Hour)
	entry := BanHistoryEntry{
		IP:        "198.51.100.9",
		BannedAt:  base.Add(10 * time.Minute),
		ExpiresAt: &exp,
	}
	next, changed := UpsertBanHistory(history, entry, 3)
	if !changed {
		t.Fatalf("expected changed=true")
	}
	// Mutate caller's time pointer after upsert.
	exp = base.Add(99 * time.Hour)
	if next[0].ExpiresAt == nil || !next[0].ExpiresAt.Equal(base.Add(2*time.Hour)) {
		t.Fatalf("ExpiresAt pointer aliased caller variable: got %v", next[0].ExpiresAt)
	}

	// Empty IP is ignored.
	_, changed = UpsertBanHistory(next, BanHistoryEntry{IP: "   ", BannedAt: base.Add(20 * time.Minute)}, 3)
	if changed {
		t.Fatalf("expected changed=false for blank IP")
	}
}

func TestUpsertBanHistoryDefaultCap(t *testing.T) {
	base := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	var history []BanHistoryEntry

	for i := 0; i < DefaultMaxBanHistory+5; i++ {
		var changed bool
		history, changed = UpsertBanHistory(history, BanHistoryEntry{
			IP:       "203.0.113.1",
			BannedAt: base.Add(time.Duration(i) * time.Minute),
		}, 0)
		if !changed {
			t.Fatalf("iteration %d: expected changed=true", i)
		}
	}

	if len(history) != DefaultMaxBanHistory {
		t.Fatalf("expected default cap %d, got %d", DefaultMaxBanHistory, len(history))
	}
	wantNewest := base.Add(time.Duration(DefaultMaxBanHistory+4) * time.Minute)
	if !history[0].BannedAt.Equal(wantNewest) {
		t.Fatalf("expected newest BannedAt=%v, got %v", wantNewest, history[0].BannedAt)
	}
}
