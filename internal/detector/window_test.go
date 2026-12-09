package detector

import (
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
)

func TestExtractorPresets(t *testing.T) {
	cases := []struct {
		name      string
		preset    string
		line      string
		wantIP    string
		wantMatch bool
	}{
		{
			name:      "sshd failed password",
			preset:    "sshd",
			line:      "May 10 12:00:01 sshd[1234]: Failed password for invalid user admin from 203.0.113.42 port 54321 ssh2",
			wantIP:    "203.0.113.42",
			wantMatch: true,
		},
		{
			name:      "sshd invalid user ipv6",
			preset:    "sshd",
			line:      "May 10 12:00:01 sshd[1234]: Invalid user root from 2001:db8::cafe port 54321",
			wantIP:    "2001:db8::cafe",
			wantMatch: true,
		},
		{
			name:      "sshd ignores accepted password",
			preset:    "sshd",
			line:      "May 10 12:00:01 sshd[1234]: Accepted password for alice from 203.0.113.42 port 54321 ssh2",
			wantMatch: false,
		},
		{
			name:      "nginx-http-auth password mismatch",
			preset:    "nginx-http-auth",
			line:      `2026/05/10 12:00:01 [error] 42#42: *9 user "admin": password mismatch, client: 198.51.100.7, server: example.com`,
			wantIP:    "198.51.100.7",
			wantMatch: true,
		},
		{
			name:      "http-401 matches unauthorized",
			preset:    "http-401",
			line:      `192.0.2.55 - - [10/May/2026:12:00:01 +0000] "POST /api/login HTTP/1.1" 401 42`,
			wantIP:    "192.0.2.55",
			wantMatch: true,
		},
		{
			name:      "http-401 ignores healthz",
			preset:    "http-401",
			line:      `192.0.2.55 - - [10/May/2026:12:00:01 +0000] "GET /healthz HTTP/1.1" 401 0`,
			wantMatch: false,
		},
		{
			name:      "http-404-scan matches wp-login",
			preset:    "http-404-scan",
			line:      `203.0.113.99 - - [10/May/2026:12:00:01 +0000] "GET /wp-login.php HTTP/1.1" 404 153`,
			wantIP:    "203.0.113.99",
			wantMatch: true,
		},
		{
			name:      "http-404-scan ignores normal path",
			preset:    "http-404-scan",
			line:      `203.0.113.99 - - [10/May/2026:12:00:01 +0000] "GET /about HTTP/1.1" 404 153`,
			wantMatch: false,
		},
		{
			name:      "postgres-auth password failure",
			preset:    "postgres-auth",
			line:      `2026-05-10 12:00:01 UTC [101] FATAL:  password authentication failed for user "postgres" host=198.51.100.88`,
			wantIP:    "198.51.100.88",
			wantMatch: true,
		},
		{
			name:      "postgres-auth no pg_hba entry",
			preset:    "postgres-auth",
			line:      `2026-05-10 12:00:01 UTC [101] FATAL:  no pg_hba.conf entry for host "198.51.100.89", user "app"`,
			wantIP:    "198.51.100.89",
			wantMatch: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ext, err := NewExtractorFromSpec(v1alpha1.DetectionSpec{Preset: tc.preset})
			if err != nil {
				t.Fatalf("NewExtractorFromSpec(%q) error: %v", tc.preset, err)
			}
			gotIP, ok := ext.ExtractIP(tc.line)
			if ok != tc.wantMatch {
				t.Fatalf("ExtractIP(%q) matched=%v, want %v (ip=%q)", tc.line, ok, tc.wantMatch, gotIP)
			}
			if ok && gotIP != tc.wantIP {
				t.Fatalf("ExtractIP(%q) ip=%q, want %q", tc.line, gotIP, tc.wantIP)
			}
		})
	}

	if _, err := ResolvePreset("does-not-exist"); err == nil {
		t.Fatal("expected error for unknown preset")
	}
	if len(PresetNames()) != 14 {
		t.Fatalf("expected 14 built-in presets, got %v", PresetNames())
	}
}

func TestExtractorMultiPatternAndIgnorePatterns(t *testing.T) {
	ext, err := NewExtractorFromSpec(v1alpha1.DetectionSpec{
		Patterns: []string{
			`failed login from (?P<ip>\S+)`,
			`invalid token ip=(?P<ip>\S+)`,
		},
		IgnorePatterns: []string{
			`\[healthcheck\]`,
			`user=probe`,
		},
	})
	if err != nil {
		t.Fatalf("NewExtractorFromSpec error: %v", err)
	}

	if ip, ok := ext.ExtractIP("failed login from 203.0.113.10"); !ok || ip != "203.0.113.10" {
		t.Fatalf("pattern 1 failed: got (%q, %v)", ip, ok)
	}
	if ip, ok := ext.ExtractIP("invalid token ip=198.51.100.20:54321"); !ok || ip != "198.51.100.20" {
		t.Fatalf("pattern 2 with port failed: got (%q, %v)", ip, ok)
	}
	if ip, ok := ext.ExtractIP("failed login from 203.0.113.10 [healthcheck]"); ok {
		t.Fatalf("expected ignorePattern to skip healthcheck, got (%q, %v)", ip, ok)
	}
	if ip, ok := ext.ExtractIP("invalid token ip=198.51.100.20 user=probe"); ok {
		t.Fatalf("expected ignorePattern to skip probe, got (%q, %v)", ip, ok)
	}
}

func TestExtractorJSONAndXFF(t *testing.T) {
	ext, err := NewExtractor(`"status":\s*401`, "x_forwarded_for", 1)
	if err != nil {
		t.Fatalf("NewExtractor error: %v", err)
	}

	// XFF: client, edge-cdn -> trustedProxyHops=1 strips edge-cdn and returns client.
	line := `{"status": 401, "x_forwarded_for": "198.51.100.1, ::ffff:203.0.113.9, 10.0.0.5"}`
	ip, ok := ext.ExtractIP(line)
	if !ok || ip != "203.0.113.9" {
		t.Fatalf("expected unmapped 203.0.113.9, got (%q, %v)", ip, ok)
	}

	// Fewer hops than trustedProxyHops clamps to index 0.
	lineShort := `{"status": 401, "x_forwarded_for": "203.0.113.77"}`
	ip, ok = ext.ExtractIP(lineShort)
	if !ok || ip != "203.0.113.77" {
		t.Fatalf("expected clamped 203.0.113.77, got (%q, %v)", ip, ok)
	}

	// Non-matching status or malformed JSON returns false.
	if _, ok := ext.ExtractIP(`{"status": 200, "x_forwarded_for": "203.0.113.77"}`); ok {
		t.Fatal("expected non-401 line not to match")
	}
	if _, ok := ext.ExtractIP(`"status": 401 not-json`); ok {
		t.Fatal("expected invalid JSON not to match")
	}
	if _, ok := ext.ExtractIP(`{"status": 401, "x_forwarded_for": 12345}`); ok {
		t.Fatal("expected non-string ipField not to match")
	}
}

func TestExtractorValidationErrors(t *testing.T) {
	invalidSpecs := []v1alpha1.DetectionSpec{
		{}, // nothing configured
		{Pattern: `[invalid`},
		{Pattern: `failed login from \S+`}, // missing (?P<ip>...) when ipField is empty
		{Pattern: `failed login from (?P<ip>\S+)`, IgnorePatterns: []string{`[bad`}},
		{Pattern: `failed login from (?P<ip>\S+)`, TrustedProxyHops: -1},
		{Preset: "unknown"},
	}

	for i, spec := range invalidSpecs {
		if _, err := NewExtractorFromSpec(spec); err == nil {
			t.Errorf("case %d: expected error for invalid spec %+v", i, spec)
		}
	}
}

func TestSlidingWindowThresholdAndAllowlist(t *testing.T) {
	w, err := NewSlidingWindow(3, 30*time.Second, []string{
		"10.0.0.0/8",
		"203.0.113.1",
		"2001:db8:abcd::/48",
		"::1",
	})
	if err != nil {
		t.Fatalf("NewSlidingWindow error: %v", err)
	}

	base := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)

	// Allowlisted IPs (IPv4 CIDR, single IPv4, IPv4-mapped IPv6, IPv6 CIDR, single IPv6) never trigger.
	for _, allowed := range []string{"10.244.1.5", "203.0.113.1", "::ffff:203.0.113.1", "2001:db8:abcd::42", "::1"} {
		if !w.IsAllowlisted(allowed) {
			t.Fatalf("expected %s to be allowlisted", allowed)
		}
		for i := 0; i < 5; i++ {
			if triggered, _ := w.Record(allowed, base.Add(time.Duration(i)*time.Second)); triggered {
				t.Fatalf("allowlisted IP %s should never trigger", allowed)
			}
		}
	}

	// Non-allowlisted IP hits outside findTime expire properly.
	if triggered, count := w.Record("198.51.100.42", base); triggered || count != 1 {
		t.Fatalf("hit 1: got (%v, %d), want (false, 1)", triggered, count)
	}
	if triggered, count := w.Record("198.51.100.42", base.Add(10*time.Second)); triggered || count != 2 {
		t.Fatalf("hit 2: got (%v, %d), want (false, 2)", triggered, count)
	}
	// Advance past first hit's 30s cutoff -> only hit 2 + this hit remain (count=2, no trigger).
	if triggered, count := w.Record("198.51.100.42", base.Add(35*time.Second)); triggered || count != 2 {
		t.Fatalf("hit 3 after slide: got (%v, %d), want (false, 2)", triggered, count)
	}
	// IPv4-mapped IPv6 normalizes to same IPv4 bucket and triggers 3rd hit!
	if triggered, count := w.Record("::ffff:198.51.100.42", base.Add(36*time.Second)); !triggered || count != 3 {
		t.Fatalf("hit 4 mapped IPv6: got (%v, %d), want (true, 3)", triggered, count)
	}
	// Bucket is reset after trigger.
	if triggered, count := w.Record("198.51.100.42", base.Add(37*time.Second)); triggered || count != 1 {
		t.Fatalf("hit after reset: got (%v, %d), want (false, 1)", triggered, count)
	}
}

func TestSlidingWindowRecidiveEscalation(t *testing.T) {
	w, err := NewSlidingWindow(3, 30*time.Second, nil)
	if err != nil {
		t.Fatalf("NewSlidingWindow error: %v", err)
	}

	base := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	baseDur := 1 * time.Minute

	// Disabled increment always returns base duration, offense 1, escalated=false.
	dur, off, esc := w.NextBanDuration("198.51.100.5", base, baseDur, nil)
	if dur != baseDur || off != 1 || esc {
		t.Fatalf("nil inc: got (%s, %d, %v)", dur, off, esc)
	}
	dur, off, esc = w.NextBanDuration("198.51.100.5", base, baseDur, &v1alpha1.BanIncrementSpec{Enabled: false})
	if dur != baseDur || off != 1 || esc {
		t.Fatalf("disabled inc: got (%s, %d, %v)", dur, off, esc)
	}

	inc := &v1alpha1.BanIncrementSpec{
		Enabled:        true,
		Multiplier:     2,
		MaxBanDuration: metav1.Duration{Duration: 5 * time.Minute},
		RecidiveWindow: metav1.Duration{Duration: 1 * time.Hour},
	}

	// 1st offense: 1m
	dur, off, esc = w.NextBanDuration("198.51.100.9", base, baseDur, inc)
	if dur != 1*time.Minute || off != 1 || esc {
		t.Fatalf("offense 1: got (%s, %d, %v), want (1m, 1, false)", dur, off, esc)
	}
	// 2nd offense: 2m (escalated)
	dur, off, esc = w.NextBanDuration("198.51.100.9", base.Add(5*time.Minute), baseDur, inc)
	if dur != 2*time.Minute || off != 2 || !esc {
		t.Fatalf("offense 2: got (%s, %d, %v), want (2m, 2, true)", dur, off, esc)
	}
	// 3rd offense: 4m (escalated)
	dur, off, esc = w.NextBanDuration("198.51.100.9", base.Add(15*time.Minute), baseDur, inc)
	if dur != 4*time.Minute || off != 3 || !esc {
		t.Fatalf("offense 3: got (%s, %d, %v), want (4m, 3, true)", dur, off, esc)
	}
	// 4th offense: 8m capped at 5m (escalated)
	dur, off, esc = w.NextBanDuration("198.51.100.9", base.Add(25*time.Minute), baseDur, inc)
	if dur != 5*time.Minute || off != 4 || !esc {
		t.Fatalf("offense 4 capped: got (%s, %d, %v), want (5m, 4, true)", dur, off, esc)
	}
	// After RecidiveWindow (1h) elapses beyond all previous offenses -> resets to offense 1 (1m)!
	dur, off, esc = w.NextBanDuration("198.51.100.9", base.Add(2*time.Hour), baseDur, inc)
	if dur != 1*time.Minute || off != 1 || esc {
		t.Fatalf("after recidive window: got (%s, %d, %v), want (1m, 1, false)", dur, off, esc)
	}
}

func TestSlidingWindowConcurrentAccess(t *testing.T) {
	w, err := NewSlidingWindow(5, 1*time.Minute, nil)
	if err != nil {
		t.Fatalf("NewSlidingWindow error: %v", err)
	}

	var wg sync.WaitGroup
	now := time.Now()
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				w.Record("203.0.113.50", now.Add(time.Duration(i)*time.Millisecond))
			}
		}(g)
	}
	wg.Wait()
}

func TestSlidingWindowExportAndHydrateAcrossRestart(t *testing.T) {
	base := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	baseDur := 1 * time.Minute
	inc := &v1alpha1.BanIncrementSpec{
		Enabled:        true,
		Multiplier:     2,
		MaxBanDuration: metav1.Duration{Duration: 10 * time.Minute},
		RecidiveWindow: metav1.Duration{Duration: 1 * time.Hour},
	}

	w1, err := NewSlidingWindow(3, 30*time.Second, nil)
	if err != nil {
		t.Fatalf("NewSlidingWindow w1 error: %v", err)
	}

	// 1st and 2nd offenses before simulated restart.
	dur, off, esc := w1.NextBanDuration("203.0.113.42", base, baseDur, inc)
	if dur != 1*time.Minute || off != 1 || esc {
		t.Fatalf("offense 1: got (%s, %d, %v), want (1m, 1, false)", dur, off, esc)
	}
	dur, off, esc = w1.NextBanDuration("203.0.113.42", base.Add(5*time.Minute), baseDur, inc)
	if dur != 2*time.Minute || off != 2 || !esc {
		t.Fatalf("offense 2: got (%s, %d, %v), want (2m, 2, true)", dur, off, esc)
	}

	exported := w1.ExportOffenses(base.Add(6 * time.Minute))
	rec, ok := exported["203.0.113.42/32"]
	if !ok {
		t.Fatalf("expected exported record for 203.0.113.42/32, got %+v", exported)
	}
	if rec.Count != 2 || !rec.LastOffense.Equal(base.Add(5*time.Minute)) {
		t.Fatalf("unexpected exported record: %+v", rec)
	}

	// Round-trip through snapshot JSON as in ConfigMap checkpointing.
	payload, err := MarshalOffenseSnapshot(exported, base.Add(6*time.Minute), inc.RecidiveWindow.Duration, DefaultMaxOffenseEntries)
	if err != nil {
		t.Fatalf("MarshalOffenseSnapshot error: %v", err)
	}
	restored, err := UnmarshalOffenseSnapshot(payload, base.Add(10*time.Minute), inc.RecidiveWindow.Duration)
	if err != nil {
		t.Fatalf("UnmarshalOffenseSnapshot error: %v", err)
	}

	// Simulated controller restart: fresh SlidingWindow hydrated from checkpoint.
	w2, err := NewSlidingWindow(3, 30*time.Second, nil)
	if err != nil {
		t.Fatalf("NewSlidingWindow w2 error: %v", err)
	}
	w2.HydrateOffenses(restored)

	// 3rd offense escalates cleanly to 4m (offenseCount=3).
	dur, off, esc = w2.NextBanDuration("203.0.113.42", base.Add(15*time.Minute), baseDur, inc)
	if dur != 4*time.Minute || off != 3 || !esc {
		t.Fatalf("offense 3 after restart: got (%s, %d, %v), want (4m, 3, true)", dur, off, esc)
	}
}
