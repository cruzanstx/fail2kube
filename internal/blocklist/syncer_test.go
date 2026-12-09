package blocklist

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestParseCIDRList(t *testing.T) {
	feed := strings.Join([]string{
		"; Spamhaus DROP List 2026-01-01",
		"# FireHOL level 1 header",
		"",
		"   ",
		"1.2.3.0/24 ; SBL12345",
		"198.51.100.42/24 # host bits should be masked",
		"203.0.113.5",
		"203.0.113.5/32 ; duplicate of bare IPv4",
		"::ffff:203.0.113.5 ; IPv4-mapped IPv6 duplicate",
		"::ffff:192.0.2.99/120 ; IPv4-mapped IPv6 CIDR",
		"2001:db8::1",
		"2001:db8:abcd::42/48 ; IPv6 host bits masked",
		"not-an-ip",
		"999.999.999.999 ; bad octets",
		"10.0.0.1/99 # invalid prefix",
		"\t192.0.2.10\t",
	}, "\r\n")

	cidrs, truncated, invalidLines, err := ParseCIDRList(strings.NewReader(feed), 0)
	if err != nil {
		t.Fatalf("ParseCIDRList returned unexpected error: %v", err)
	}
	if truncated {
		t.Fatalf("expected truncated=false, got true")
	}
	if invalidLines != 3 {
		t.Fatalf("expected invalidLines=3, got %d", invalidLines)
	}

	want := []string{
		"1.2.3.0/24",
		"192.0.2.0/24",
		"192.0.2.10/32",
		"198.51.100.0/24",
		"2001:db8::1/128",
		"2001:db8:abcd::/48",
		"203.0.113.5/32",
	}
	if !slices.Equal(cidrs, want) {
		t.Fatalf("cidrs mismatch:\ngot:  %v\nwant: %v", cidrs, want)
	}
}

func TestParseCIDRListTruncationAndEdgeCases(t *testing.T) {
	if _, _, _, err := ParseCIDRList(nil, 10); err == nil {
		t.Fatal("expected error for nil reader")
	}

	cidrs, truncated, invalidLines, err := ParseCIDRList(strings.NewReader(""), 10)
	if err != nil {
		t.Fatalf("unexpected error on empty reader: %v", err)
	}
	if len(cidrs) != 0 || truncated || invalidLines != 0 {
		t.Fatalf("expected empty result, got cidrs=%v truncated=%v invalid=%d", cidrs, truncated, invalidLines)
	}

	feed := "203.0.113.4\n203.0.113.2\n203.0.113.1\n203.0.113.3\n203.0.113.2\n"

	// Cap equal to unique count -> not truncated.
	cidrs, truncated, _, err = ParseCIDRList(strings.NewReader(feed), 4)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if truncated {
		t.Fatalf("expected truncated=false when unique count equals maxCIDRs")
	}
	if len(cidrs) != 4 {
		t.Fatalf("expected 4 cidrs, got %d", len(cidrs))
	}

	// Cap smaller than unique count -> deterministically sorted then truncated.
	cidrs, truncated, _, err = ParseCIDRList(strings.NewReader(feed), 2)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !truncated {
		t.Fatalf("expected truncated=true")
	}
	want := []string{"203.0.113.1/32", "203.0.113.2/32"}
	if !slices.Equal(cidrs, want) {
		t.Fatalf("got %v, want %v", cidrs, want)
	}
}

func TestPresets(t *testing.T) {
	wantNames := []string{
		"firehol-l1",
		"spamhaus-drop",
		"spamhaus-dropv6",
		"tor-exit",
	}
	gotNames := PresetNames()
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("PresetNames() = %v, want %v", gotNames, wantNames)
	}

	wantURLs := map[string]string{
		"spamhaus-drop":   "https://www.spamhaus.org/drop/drop.txt",
		"spamhaus-dropv6": "https://www.spamhaus.org/drop/dropv6.txt",
		"tor-exit":        "https://check.torproject.org/torbulkexitlist",
		"firehol-l1":      "https://iplists.firehol.org/files/firehol_level1.netset",
	}
	for name, wantURL := range wantURLs {
		gotURL, ok := PresetURL(name)
		if !ok || gotURL != wantURL {
			t.Fatalf("PresetURL(%q) = (%q, %v), want (%q, true)", name, gotURL, ok, wantURL)
		}
	}

	if _, ok := PresetURL("does-not-exist"); ok {
		t.Fatal("expected unknown preset to return ok=false")
	}
}

func TestSyncerHTTPETagAndNotModified(t *testing.T) {
	const etag = `"v1-abc"`
	var sawIfNoneMatch atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == etag {
			sawIfNoneMatch.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		_, _ = w.Write([]byte("198.51.100.0/24 ; SBL1\n203.0.113.7\n"))
	}))
	defer srv.Close()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	syncer := NewSyncer(
		WithHTTPClient(srv.Client()),
		WithClock(func() time.Time { return now }),
	)

	src := SourceConfig{
		Name: "test-etag",
		URL:  srv.URL,
	}

	// First fetch -> 200 OK.
	res1, err := syncer.Sync(context.Background(), src)
	if err != nil {
		t.Fatalf("first Sync failed: %v", err)
	}
	if res1.NotModified {
		t.Fatal("expected NotModified=false on first sync")
	}
	if res1.ETag != etag {
		t.Fatalf("ETag = %q, want %q", res1.ETag, etag)
	}
	if !res1.FetchedAt.Equal(now) {
		t.Fatalf("FetchedAt = %v, want %v", res1.FetchedAt, now)
	}
	wantCIDRs := []string{"198.51.100.0/24", "203.0.113.7/32"}
	if !slices.Equal(res1.CIDRs, wantCIDRs) {
		t.Fatalf("CIDRs = %v, want %v", res1.CIDRs, wantCIDRs)
	}

	// Mutating returned slice must not corrupt cached CIDRs.
	res1.CIDRs[0] = "0.0.0.0/0"

	// Second fetch -> 304 Not Modified, returns cached CIDRs.
	now = now.Add(10 * time.Minute)
	res2, err := syncer.Sync(context.Background(), src)
	if err != nil {
		t.Fatalf("second Sync failed: %v", err)
	}
	if !res2.NotModified {
		t.Fatal("expected NotModified=true on second sync")
	}
	if sawIfNoneMatch.Load() != 1 {
		t.Fatalf("expected server to receive If-None-Match once, got %d", sawIfNoneMatch.Load())
	}
	if !slices.Equal(res2.CIDRs, wantCIDRs) {
		t.Fatalf("cached CIDRs = %v, want %v", res2.CIDRs, wantCIDRs)
	}
	if !res2.FetchedAt.Equal(now) {
		t.Fatalf("FetchedAt = %v, want %v", res2.FetchedAt, now)
	}

	// Forget clears cache -> next sync does not send If-None-Match.
	syncer.Forget(SourceKey(src))
	res3, err := syncer.Sync(context.Background(), src)
	if err != nil {
		t.Fatalf("third Sync after Forget failed: %v", err)
	}
	if res3.NotModified {
		t.Fatal("expected NotModified=false after Forget")
	}
	if sawIfNoneMatch.Load() != 1 {
		t.Fatalf("expected no If-None-Match after Forget, count=%d", sawIfNoneMatch.Load())
	}
}

func TestSyncerHTTPIfModifiedSinceAndCustomHeaders(t *testing.T) {
	const lastMod = "Mon, 01 Jun 2026 10:00:00 GMT"
	var gotAuth, gotCustomUA, gotIMS string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotCustomUA = r.Header.Get("User-Agent")
		gotIMS = r.Header.Get("If-Modified-Since")
		if gotIMS == lastMod {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Last-Modified", lastMod)
		_, _ = w.Write([]byte("192.0.2.1\n"))
	}))
	defer srv.Close()

	syncer := NewSyncer(WithHTTPClient(srv.Client()))
	src := SourceConfig{
		Name: "custom-hdr",
		URL:  srv.URL,
		Headers: map[string]string{
			"Authorization": "Bearer secret-token",
			"User-Agent":    "custom-agent/1.0",
		},
	}

	res1, err := syncer.Sync(context.Background(), src)
	if err != nil {
		t.Fatalf("first Sync failed: %v", err)
	}
	if gotAuth != "Bearer secret-token" {
		t.Fatalf("Authorization header = %q, want %q", gotAuth, "Bearer secret-token")
	}
	if gotCustomUA != "custom-agent/1.0" {
		t.Fatalf("User-Agent header = %q, want %q", gotCustomUA, "custom-agent/1.0")
	}
	if res1.LastModified != lastMod {
		t.Fatalf("LastModified = %q, want %q", res1.LastModified, lastMod)
	}

	res2, err := syncer.Sync(context.Background(), src)
	if err != nil {
		t.Fatalf("second Sync failed: %v", err)
	}
	if !res2.NotModified {
		t.Fatal("expected NotModified=true on If-Modified-Since match")
	}
	if gotIMS != lastMod {
		t.Fatalf("If-Modified-Since = %q, want %q", gotIMS, lastMod)
	}
	if !slices.Equal(res2.CIDRs, []string{"192.0.2.1/32"}) {
		t.Fatalf("CIDRs = %v, want [192.0.2.1/32]", res2.CIDRs)
	}
}

func TestSyncerHTTPNon2xxErrors(t *testing.T) {
	for _, code := range []int{http.StatusForbidden, http.StatusNotFound, http.StatusTooManyRequests, http.StatusInternalServerError} {
		t.Run(fmt.Sprintf("status_%d", code), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(code)
			}))
			defer srv.Close()

			syncer := NewSyncer(WithHTTPClient(srv.Client()))
			_, err := syncer.Sync(context.Background(), SourceConfig{
				Name: "err-feed",
				URL:  srv.URL,
			})
			if err == nil {
				t.Fatalf("expected error for HTTP %d, got nil", code)
			}
		})
	}
}

func TestSyncerMaxBytesLimit(t *testing.T) {
	body := "192.0.2.1/32\n192.0.2.2/32\n" // 26 bytes
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	// Limit smaller than body -> ErrBodyTooLarge.
	smallSyncer := NewSyncer(WithHTTPClient(srv.Client()), WithMaxBytes(16))
	_, err := smallSyncer.Sync(context.Background(), SourceConfig{
		Name: "too-big",
		URL:  srv.URL,
	})
	if !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("expected ErrBodyTooLarge, got %v", err)
	}

	// Limit equal to body -> succeeds.
	exactSyncer := NewSyncer(WithHTTPClient(srv.Client()), WithMaxBytes(int64(len(body))))
	res, err := exactSyncer.Sync(context.Background(), SourceConfig{
		Name: "exact-fit",
		URL:  srv.URL,
	})
	if err != nil {
		t.Fatalf("expected success at exact MaxBytes, got %v", err)
	}
	if !slices.Equal(res.CIDRs, []string{"192.0.2.1/32", "192.0.2.2/32"}) {
		t.Fatalf("unexpected CIDRs: %v", res.CIDRs)
	}
}

func TestSyncerConfigMapRef(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("AddToScheme failed: %v", err)
	}

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "custom-blocklist",
			Namespace: "fail2kube-system",
		},
		Data: map[string]string{
			"cidrs.txt": "# air-gapped list\n10.20.30.40\n198.51.100.0/24 ; manual\n",
		},
		BinaryData: map[string][]byte{
			"binary.txt": []byte("2001:db8::9\n"),
		},
	}

	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cm).Build()
	syncer := NewSyncer(WithReader(fakeClient))

	// Data key
	res, err := syncer.Sync(context.Background(), SourceConfig{
		Name: "airgap-data",
		ConfigMapRef: &ConfigMapRef{
			Namespace: "fail2kube-system",
			Name:      "custom-blocklist",
			Key:       "cidrs.txt",
		},
	})
	if err != nil {
		t.Fatalf("ConfigMap Data sync failed: %v", err)
	}
	want := []string{"10.20.30.40/32", "198.51.100.0/24"}
	if !slices.Equal(res.CIDRs, want) {
		t.Fatalf("CIDRs = %v, want %v", res.CIDRs, want)
	}

	// BinaryData key
	resBin, err := syncer.Sync(context.Background(), SourceConfig{
		Name: "airgap-bin",
		ConfigMapRef: &ConfigMapRef{
			Namespace: "fail2kube-system",
			Name:      "custom-blocklist",
			Key:       "binary.txt",
		},
	})
	if err != nil {
		t.Fatalf("ConfigMap BinaryData sync failed: %v", err)
	}
	if !slices.Equal(resBin.CIDRs, []string{"2001:db8::9/128"}) {
		t.Fatalf("BinaryData CIDRs = %v, want [2001:db8::9/128]", resBin.CIDRs)
	}

	// Missing key
	if _, err := syncer.Sync(context.Background(), SourceConfig{
		ConfigMapRef: &ConfigMapRef{
			Namespace: "fail2kube-system",
			Name:      "custom-blocklist",
			Key:       "missing.txt",
		},
	}); err == nil {
		t.Fatal("expected error for missing ConfigMap key")
	}

	// Missing ConfigMap
	if _, err := syncer.Sync(context.Background(), SourceConfig{
		ConfigMapRef: &ConfigMapRef{
			Namespace: "fail2kube-system",
			Name:      "does-not-exist",
			Key:       "cidrs.txt",
		},
	}); err == nil {
		t.Fatal("expected error for missing ConfigMap")
	}

	// Nil reader
	noReaderSyncer := NewSyncer()
	if _, err := noReaderSyncer.Sync(context.Background(), SourceConfig{
		ConfigMapRef: &ConfigMapRef{
			Namespace: "fail2kube-system",
			Name:      "custom-blocklist",
			Key:       "cidrs.txt",
		},
	}); err == nil {
		t.Fatal("expected error when Syncer has nil reader")
	}
}

func TestSyncerValidation(t *testing.T) {
	syncer := NewSyncer()

	cases := []struct {
		name string
		src  SourceConfig
	}{
		{name: "empty source", src: SourceConfig{}},
		{name: "preset and url", src: SourceConfig{Preset: "tor-exit", URL: "https://example.com/list.txt"}},
		{name: "unknown preset", src: SourceConfig{Preset: "nonexistent"}},
		{name: "invalid url scheme", src: SourceConfig{URL: "ftp://example.com/list.txt"}},
		{name: "negative maxCIDRs", src: SourceConfig{URL: "https://example.com/list.txt", MaxCIDRs: -1}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := syncer.Sync(context.Background(), tc.src); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestSyncAllDeduplicationGlobalCapAndPartialErrors(t *testing.T) {
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("203.0.113.3\n203.0.113.1\n198.51.100.0/24\n"))
	}))
	defer srv1.Close()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("203.0.113.1/32\n203.0.113.2\n192.0.2.5\n"))
	}))
	defer srv2.Close()

	srvFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srvFail.Close()

	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "local-list", Namespace: "default"},
		Data:       map[string]string{"list": "192.0.2.5\n2001:db8::1\n"},
	}
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cm).Build()

	syncer := NewSyncer(WithHTTPClient(srv1.Client()), WithReader(fakeClient))

	sources := []SourceConfig{
		{Name: "feed1", URL: srv1.URL},
		{Name: "broken", URL: srvFail.URL},
		{Name: "feed2", URL: srv2.URL},
		{Name: "cm", ConfigMapRef: &ConfigMapRef{Namespace: "default", Name: "local-list", Key: "list"}},
	}

	// Without global cap: 6 unique CIDRs across 3 healthy sources + 1 error.
	cidrs, truncated, errs := syncer.SyncAll(context.Background(), sources, 0)
	if len(errs) != 1 {
		t.Fatalf("expected 1 error, got %d: %v", len(errs), errs)
	}
	if truncated {
		t.Fatal("expected truncated=false when globalMaxCIDRs=0")
	}
	wantAll := []string{
		"192.0.2.5/32",
		"198.51.100.0/24",
		"2001:db8::1/128",
		"203.0.113.1/32",
		"203.0.113.2/32",
		"203.0.113.3/32",
	}
	if !slices.Equal(cidrs, wantAll) {
		t.Fatalf("SyncAll CIDRs = %v, want %v", cidrs, wantAll)
	}

	// With global cap = 3: deterministically truncated.
	cidrsCap, truncatedCap, errsCap := syncer.SyncAll(context.Background(), sources, 3)
	if len(errsCap) != 1 {
		t.Fatalf("expected 1 error, got %d", len(errsCap))
	}
	if !truncatedCap {
		t.Fatal("expected truncated=true when globalMaxCIDRs=3")
	}
	if !slices.Equal(cidrsCap, wantAll[:3]) {
		t.Fatalf("capped CIDRs = %v, want %v", cidrsCap, wantAll[:3])
	}
}

func TestSyncerConcurrentRaceSafety(t *testing.T) {
	const etag = `"concurrent-v1"`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		_, _ = w.Write([]byte("192.0.2.1\n192.0.2.2\n198.51.100.0/24\n"))
	}))
	defer srv.Close()

	syncer := NewSyncer(WithHTTPClient(srv.Client()))

	const workers = 16
	const iterations = 20

	var wg sync.WaitGroup
	errCh := make(chan error, workers*iterations)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			src := SourceConfig{
				Name: fmt.Sprintf("feed-%d", id%4),
				URL:  srv.URL,
			}
			for j := 0; j < iterations; j++ {
				if j%7 == 0 {
					syncer.Forget(SourceKey(src))
				}
				res, err := syncer.Sync(context.Background(), src)
				if err != nil {
					errCh <- err
					return
				}
				// Mutate returned slice to verify no shared backing array races.
				if len(res.CIDRs) > 0 {
					res.CIDRs[0] = "mutated"
				}
			}
		}(i)
	}

	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent Sync error: %v", err)
	}
}
