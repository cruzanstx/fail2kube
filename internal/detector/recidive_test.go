package detector

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
)

func TestNewRecidiveTrackerValidation(t *testing.T) {
	if _, err := NewRecidiveTracker(RecidiveConfig{MaxRetry: 0, FindTime: time.Hour}); err == nil {
		t.Fatal("expected error for maxRetry=0")
	}
	if _, err := NewRecidiveTracker(RecidiveConfig{MaxRetry: 3, FindTime: 0}); err == nil {
		t.Fatal("expected error for findTime=0")
	}
	if _, err := NewRecidiveTracker(RecidiveConfig{MaxRetry: 3, FindTime: -time.Second}); err == nil {
		t.Fatal("expected error for negative findTime")
	}
	if _, err := NewRecidiveTracker(RecidiveConfig{
		MaxRetry:  3,
		FindTime:  time.Hour,
		Allowlist: []string{"not-an-ip"},
	}); err == nil {
		t.Fatal("expected error for invalid allowlist entry")
	}
}

func TestRecidiveMultiJailAggregation(t *testing.T) {
	tr, err := NewRecidiveTracker(RecidiveConfig{
		RecidivePolicyNamespace: "fail2kube",
		RecidivePolicyName:      "recidive",
		IgnoreManualBans:        true,
		MaxRetry:                3,
		FindTime:                24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewRecidiveTracker error: %v", err)
	}

	base := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)

	// 1st ban from sshd (bare IPv4)
	trig, count, cidr := tr.RecordBan(BanEvent{
		UID:        "uid-sshd-1",
		Namespace:  "default",
		PolicyName: "sshd",
		IP:         "203.0.113.42",
		Source:     v1alpha1.BanSourceDetected,
		Timestamp:  base,
	})
	if trig || count != 1 || cidr != "203.0.113.42/32" {
		t.Fatalf("strike 1: got (%v, %d, %q), want (false, 1, 203.0.113.42/32)", trig, count, cidr)
	}

	// 2nd ban from http-401 (already CIDR)
	trig, count, cidr = tr.RecordBan(BanEvent{
		UID:        "uid-http-2",
		Namespace:  "ingress",
		PolicyName: "http-401",
		IP:         "203.0.113.42/32",
		Source:     v1alpha1.BanSourceDetected,
		Timestamp:  base.Add(10 * time.Minute),
	})
	if trig || count != 2 || cidr != "203.0.113.42/32" {
		t.Fatalf("strike 2: got (%v, %d, %q), want (false, 2, 203.0.113.42/32)", trig, count, cidr)
	}

	// 3rd ban from nginx-botsearch (IPv4-mapped IPv6) -> triggers recidive!
	trig, count, cidr = tr.RecordBan(BanEvent{
		UID:        "uid-nginx-3",
		Namespace:  "web",
		PolicyName: "nginx-botsearch",
		IP:         "::ffff:203.0.113.42",
		Source:     v1alpha1.BanSourceDetected,
		Timestamp:  base.Add(20 * time.Minute),
	})
	if !trig || count != 3 || cidr != "203.0.113.42/32" {
		t.Fatalf("strike 3: got (%v, %d, %q), want (true, 3, 203.0.113.42/32)", trig, count, cidr)
	}

	// Strike window was reset; a new 4th distinct ban starts at count=1.
	trig, count, cidr = tr.RecordBan(BanEvent{
		UID:        "uid-sshd-4",
		Namespace:  "default",
		PolicyName: "sshd",
		IP:         "203.0.113.42",
		Source:     v1alpha1.BanSourceDetected,
		Timestamp:  base.Add(30 * time.Minute),
	})
	if trig || count != 1 || cidr != "203.0.113.42/32" {
		t.Fatalf("post-reset strike 1: got (%v, %d, %q), want (false, 1, 203.0.113.42/32)", trig, count, cidr)
	}
}

func TestRecidiveIdempotencyDuplicateUID(t *testing.T) {
	tr, err := NewRecidiveTracker(RecidiveConfig{
		RecidivePolicyName: "recidive",
		MaxRetry:           3,
		FindTime:           1 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewRecidiveTracker error: %v", err)
	}

	base := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)

	// Reconciling the same BannedIP 5 times must only count as 1 strike.
	for i := 0; i < 5; i++ {
		trig, count, cidr := tr.RecordBan(BanEvent{
			UID:        "same-bannedip-uid",
			Namespace:  "default",
			PolicyName: "sshd",
			IP:         "198.51.100.10",
			Source:     v1alpha1.BanSourceDetected,
			Timestamp:  base.Add(time.Duration(i) * time.Minute),
		})
		if trig {
			t.Fatalf("reconcile %d unexpectedly triggered recidive", i)
		}
		if count != 1 {
			t.Fatalf("reconcile %d count=%d, want 1", i, count)
		}
		if cidr != "198.51.100.10/32" {
			t.Fatalf("reconcile %d cidr=%q, want 198.51.100.10/32", i, cidr)
		}
	}

	// Add 2 more distinct UIDs to trigger.
	if trig, count, _ := tr.RecordBan(BanEvent{
		UID:        "uid-2",
		PolicyName: "http-401",
		IP:         "198.51.100.10",
		Timestamp:  base.Add(10 * time.Minute),
	}); trig || count != 2 {
		t.Fatalf("uid-2: got (%v, %d), want (false, 2)", trig, count)
	}
	if trig, count, _ := tr.RecordBan(BanEvent{
		UID:        "uid-3",
		PolicyName: "nginx-botsearch",
		IP:         "198.51.100.10",
		Timestamp:  base.Add(15 * time.Minute),
	}); !trig || count != 3 {
		t.Fatalf("uid-3: got (%v, %d), want (true, 3)", trig, count)
	}

	// Re-reconciling already-seen UIDs after trigger must NOT re-trigger or start new count.
	for _, uid := range []string{"same-bannedip-uid", "uid-2", "uid-3"} {
		trig, count, cidr := tr.RecordBan(BanEvent{
			UID:        uid,
			PolicyName: "sshd",
			IP:         "198.51.100.10",
			Timestamp:  base.Add(20 * time.Minute),
		})
		if trig || count != 0 || cidr != "198.51.100.10/32" {
			t.Fatalf("post-trigger duplicate %s: got (%v, %d, %q), want (false, 0, 198.51.100.10/32)", uid, trig, count, cidr)
		}
	}
}

func TestRecidiveSelfLoopPrevention(t *testing.T) {
	tr, err := NewRecidiveTracker(RecidiveConfig{
		RecidivePolicyNamespace: "fail2kube-system",
		RecidivePolicyName:      "global-recidive",
		// Even if misconfigured to include self in SourcePolicies, self must still be ignored.
		SourcePolicies: []string{"fail2kube-system/global-recidive", "sshd"},
		MaxRetry:       1,
		FindTime:       time.Hour,
	})
	if err != nil {
		t.Fatalf("NewRecidiveTracker error: %v", err)
	}

	base := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)

	trig, count, cidr := tr.RecordBan(BanEvent{
		UID:        "self-uid-1",
		Namespace:  "fail2kube-system",
		PolicyName: "global-recidive",
		IP:         "203.0.113.5",
		Source:     v1alpha1.BanSourceDetected,
		Timestamp:  base,
	})
	if trig || count != 0 || cidr != "" {
		t.Fatalf("self-policy event must be ignored, got (%v, %d, %q)", trig, count, cidr)
	}

	// Non-self policy still triggers.
	trig, count, cidr = tr.RecordBan(BanEvent{
		UID:        "sshd-uid-1",
		Namespace:  "default",
		PolicyName: "sshd",
		IP:         "203.0.113.5",
		Source:     v1alpha1.BanSourceDetected,
		Timestamp:  base,
	})
	if !trig || count != 1 || cidr != "203.0.113.5/32" {
		t.Fatalf("non-self policy should trigger, got (%v, %d, %q)", trig, count, cidr)
	}

	// When RecidivePolicyNamespace is empty, RecidivePolicyName is ignored in any namespace.
	unscoped, err := NewRecidiveTracker(RecidiveConfig{
		RecidivePolicyName: "recidive",
		MaxRetry:           1,
		FindTime:           time.Hour,
	})
	if err != nil {
		t.Fatalf("NewRecidiveTracker error: %v", err)
	}
	if trig, count, _ := unscoped.RecordBan(BanEvent{
		UID:        "self-any-ns",
		Namespace:  "other-ns",
		PolicyName: "recidive",
		IP:         "203.0.113.6",
		Timestamp:  base,
	}); trig || count != 0 {
		t.Fatalf("unscoped self-policy must be ignored across namespaces, got (%v, %d)", trig, count)
	}
}

func TestRecidiveSourceAndExcludePolicies(t *testing.T) {
	tr, err := NewRecidiveTracker(RecidiveConfig{
		RecidivePolicyNamespace: "sec",
		RecidivePolicyName:      "recidive",
		SourcePolicies:          []string{"sshd", "prod/http-401"},
		ExcludePolicies:         []string{"staging/sshd"},
		MaxRetry:                2,
		FindTime:                time.Hour,
	})
	if err != nil {
		t.Fatalf("NewRecidiveTracker error: %v", err)
	}

	base := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)

	// Unlisted policy ignored.
	if trig, count, _ := tr.RecordBan(BanEvent{
		UID: "u1", Namespace: "prod", PolicyName: "nginx-botsearch", IP: "192.0.2.1", Timestamp: base,
	}); trig || count != 0 {
		t.Fatalf("unlisted policy should be ignored, got (%v, %d)", trig, count)
	}

	// Wrong namespace for namespaced SourcePolicy ignored.
	if trig, count, _ := tr.RecordBan(BanEvent{
		UID: "u2", Namespace: "dev", PolicyName: "http-401", IP: "192.0.2.1", Timestamp: base,
	}); trig || count != 0 {
		t.Fatalf("wrong namespace for prod/http-401 should be ignored, got (%v, %d)", trig, count)
	}

	// Excluded policy ignored even though bare "sshd" is in SourcePolicies.
	if trig, count, _ := tr.RecordBan(BanEvent{
		UID: "u3", Namespace: "staging", PolicyName: "sshd", IP: "192.0.2.1", Timestamp: base,
	}); trig || count != 0 {
		t.Fatalf("excluded staging/sshd should be ignored, got (%v, %d)", trig, count)
	}

	// Matching prod/sshd counts as 1.
	if trig, count, _ := tr.RecordBan(BanEvent{
		UID: "u4", Namespace: "prod", PolicyName: "sshd", IP: "192.0.2.1", Timestamp: base.Add(time.Minute),
	}); trig || count != 1 {
		t.Fatalf("prod/sshd should count as 1, got (%v, %d)", trig, count)
	}

	// Matching prod/http-401 triggers at 2.
	if trig, count, cidr := tr.RecordBan(BanEvent{
		UID: "u5", Namespace: "prod", PolicyName: "http-401", IP: "192.0.2.1", Timestamp: base.Add(2 * time.Minute),
	}); !trig || count != 2 || cidr != "192.0.2.1/32" {
		t.Fatalf("prod/http-401 should trigger, got (%v, %d, %q)", trig, count, cidr)
	}
}

func TestRecidiveIgnoreManualBans(t *testing.T) {
	base := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)

	ignoreManual, err := NewRecidiveTracker(RecidiveConfig{
		RecidivePolicyName: "recidive",
		IgnoreManualBans:   true,
		MaxRetry:           1,
		FindTime:           time.Hour,
	})
	if err != nil {
		t.Fatalf("NewRecidiveTracker error: %v", err)
	}

	if trig, count, _ := ignoreManual.RecordBan(BanEvent{
		UID:        "manual-1",
		PolicyName: "sshd",
		IP:         "192.0.2.50",
		Source:     v1alpha1.BanSourceManual,
		Timestamp:  base,
	}); trig || count != 0 {
		t.Fatalf("manual ban must be ignored when IgnoreManualBans=true, got (%v, %d)", trig, count)
	}

	if trig, count, _ := ignoreManual.RecordBan(BanEvent{
		UID:        "detected-1",
		PolicyName: "sshd",
		IP:         "192.0.2.50",
		Source:     v1alpha1.BanSourceDetected,
		Timestamp:  base,
	}); !trig || count != 1 {
		t.Fatalf("detected ban must trigger, got (%v, %d)", trig, count)
	}

	countManual, err := NewRecidiveTracker(RecidiveConfig{
		RecidivePolicyName: "recidive",
		IgnoreManualBans:   false,
		MaxRetry:           1,
		FindTime:           time.Hour,
	})
	if err != nil {
		t.Fatalf("NewRecidiveTracker error: %v", err)
	}

	if trig, count, _ := countManual.RecordBan(BanEvent{
		UID:        "manual-2",
		PolicyName: "sshd",
		IP:         "192.0.2.51",
		Source:     v1alpha1.BanSourceManual,
		Timestamp:  base,
	}); !trig || count != 1 {
		t.Fatalf("manual ban must trigger when IgnoreManualBans=false, got (%v, %d)", trig, count)
	}
}

func TestRecidiveAllowlistAndIPNormalization(t *testing.T) {
	tr, err := NewRecidiveTracker(RecidiveConfig{
		RecidivePolicyName: "recidive",
		MaxRetry:           1,
		FindTime:           time.Hour,
		Allowlist: []string{
			"10.0.0.0/8",
			"::ffff:192.168.1.50",
			"2001:db8:abcd::/48",
			"198.51.100.77",
		},
	})
	if err != nil {
		t.Fatalf("NewRecidiveTracker error: %v", err)
	}

	base := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)

	allowlistedCases := []string{
		"10.1.2.3",
		"10.1.2.3/32",
		"::ffff:10.1.2.3",
		"::ffff:10.1.2.0/120",
		"192.168.1.50",
		"::ffff:192.168.1.50",
		"2001:db8:abcd::42",
		"198.51.100.0/24", // overlaps allowlisted 198.51.100.77/32
	}
	for i, ip := range allowlistedCases {
		if !tr.IsAllowlisted(ip) {
			t.Fatalf("expected IsAllowlisted(%q)=true", ip)
		}
		if trig, count, cidr := tr.RecordBan(BanEvent{
			UID:        fmt.Sprintf("allow-%d", i),
			PolicyName: "sshd",
			IP:         ip,
			Timestamp:  base,
		}); trig || count != 0 || cidr != "" {
			t.Fatalf("allowlisted IP %q should not trigger, got (%v, %d, %q)", ip, trig, count, cidr)
		}
	}

	// Invalid IP is ignored safely.
	if tr.IsAllowlisted("invalid-ip") {
		t.Fatal("expected IsAllowlisted(invalid-ip)=false")
	}
	if trig, count, cidr := tr.RecordBan(BanEvent{
		UID: "bad-ip", PolicyName: "sshd", IP: "invalid-ip", Timestamp: base,
	}); trig || count != 0 || cidr != "" {
		t.Fatalf("invalid IP should be ignored, got (%v, %d, %q)", trig, count, cidr)
	}

	// Non-allowlisted IPv6 and CIDR normalize properly and trigger.
	if trig, count, cidr := tr.RecordBan(BanEvent{
		UID: "v6-1", PolicyName: "sshd", IP: "2001:db8:ffff::1", Timestamp: base,
	}); !trig || count != 1 || cidr != "2001:db8:ffff::1/128" {
		t.Fatalf("IPv6 trigger: got (%v, %d, %q), want (true, 1, 2001:db8:ffff::1/128)", trig, count, cidr)
	}
	if trig, count, cidr := tr.RecordBan(BanEvent{
		UID: "cidr-1", PolicyName: "sshd", IP: "203.0.113.99/24", Timestamp: base,
	}); !trig || count != 1 || cidr != "203.0.113.0/24" {
		t.Fatalf("CIDR trigger: got (%v, %d, %q), want (true, 1, 203.0.113.0/24)", trig, count, cidr)
	}
}

func TestRecidiveFindTimeExpiryAndPrune(t *testing.T) {
	tr, err := NewRecidiveTracker(RecidiveConfig{
		RecidivePolicyName: "recidive",
		MaxRetry:           3,
		FindTime:           10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("NewRecidiveTracker error: %v", err)
	}

	base := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)

	if trig, count, _ := tr.RecordBan(BanEvent{
		UID: "e1", PolicyName: "sshd", IP: "203.0.113.8", Timestamp: base,
	}); trig || count != 1 {
		t.Fatalf("e1: got (%v, %d), want (false, 1)", trig, count)
	}
	if trig, count, _ := tr.RecordBan(BanEvent{
		UID: "e2", PolicyName: "http-401", IP: "203.0.113.8", Timestamp: base.Add(4 * time.Minute),
	}); trig || count != 2 {
		t.Fatalf("e2: got (%v, %d), want (false, 2)", trig, count)
	}

	// At t+11m, e1 (at t+0) has expired (>10m ago), while e2 (at t+4m) is still active -> count is 2, not 3.
	if trig, count, _ := tr.RecordBan(BanEvent{
		UID: "e3", PolicyName: "nginx-botsearch", IP: "203.0.113.8", Timestamp: base.Add(11 * time.Minute),
	}); trig || count != 2 {
		t.Fatalf("e3 after e1 expiry: got (%v, %d), want (false, 2)", trig, count)
	}

	// At t+12m, e2 and e3 are active; e4 triggers!
	if trig, count, _ := tr.RecordBan(BanEvent{
		UID: "e4", PolicyName: "sshd", IP: "203.0.113.8", Timestamp: base.Add(12 * time.Minute),
	}); !trig || count != 3 {
		t.Fatalf("e4: got (%v, %d), want (true, 3)", trig, count)
	}

	// Record one more strike for another IP, then Prune past FindTime to verify complete cleanup.
	tr.RecordBan(BanEvent{
		UID: "e5", PolicyName: "sshd", IP: "203.0.113.9", Timestamp: base.Add(12 * time.Minute),
	})
	tr.Prune(base.Add(30 * time.Minute))

	tr.mu.Lock()
	remainingStrikes := len(tr.strikes)
	remainingUIDs := len(tr.seenUIDs)
	tr.mu.Unlock()
	if remainingStrikes != 0 || remainingUIDs != 0 {
		t.Fatalf("expected empty maps after Prune, got strikes=%d seenUIDs=%d", remainingStrikes, remainingUIDs)
	}
}

func TestRecidiveConcurrentStress(t *testing.T) {
	tr, err := NewRecidiveTracker(RecidiveConfig{
		RecidivePolicyNamespace: "sec",
		RecidivePolicyName:      "recidive",
		IgnoreManualBans:        true,
		MaxRetry:                3,
		FindTime:                time.Hour,
		Allowlist:               []string{"10.0.0.0/8"},
	})
	if err != nil {
		t.Fatalf("NewRecidiveTracker error: %v", err)
	}

	base := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	const workers = 12
	const distinctPerIP = 9 // 9 distinct bans across workers => exactly 3 triggers per IP

	var triggers atomic.Int64
	var wg sync.WaitGroup

	// 12 goroutines concurrently submitting the exact same 9 distinct UIDs per IP (testing idempotency under race).
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for ipIdx := 0; ipIdx < 20; ipIdx++ {
				ip := fmt.Sprintf("203.0.113.%d", ipIdx+1)
				for k := 0; k < distinctPerIP; k++ {
					trig, _, _ := tr.RecordBan(BanEvent{
						UID:        fmt.Sprintf("ip-%d-event-%d", ipIdx, k),
						Namespace:  "default",
						PolicyName: fmt.Sprintf("jail-%d", k%3),
						IP:         ip,
						Source:     v1alpha1.BanSourceDetected,
						Timestamp:  base.Add(time.Duration(k) * time.Minute),
					})
					if trig {
						triggers.Add(1)
					}
				}
				// Concurrent allowlist & prune checks.
				_ = tr.IsAllowlisted("10.1.2.3")
				if workerID%4 == 0 && ipIdx%5 == 0 {
					tr.Prune(base.Add(5 * time.Minute))
				}
			}
		}(w)
	}

	wg.Wait()

	// 20 IPs * (9 distinct events / 3 maxRetry) = exactly 60 triggers, despite 12x duplicate delivery.
	if got := triggers.Load(); got != 60 {
		t.Fatalf("concurrent stress triggers=%d, want 60", got)
	}
}
