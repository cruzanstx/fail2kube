package notifier

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func newFakeReader(t *testing.T, objs ...client.Object) client.Reader {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("add corev1 to scheme: %v", err)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
}

func sampleBanEvent(expires *time.Time) Event {
	return Event{
		Type:         EventBan,
		Timestamp:    time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
		Namespace:    "default",
		PolicyName:   "nginx-auth",
		IP:           "203.0.113.42",
		Source:       "detected",
		Reason:       "5 failed logins in 2m",
		OffenseCount: 2,
		ExpiresAt:    expires,
		Mode:         "NetworkPolicy",
		Country:      "DE",
	}
}

func TestGenericProvider(t *testing.T) {
	var (
		gotEvent  Event
		gotAuth   string
		gotCustom string
		gotCT     string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotCustom = r.Header.Get("X-Fail2Kube-Env")
		gotCT = r.Header.Get("Content-Type")
		if err := json.NewDecoder(r.Body).Decode(&gotEvent); err != nil {
			t.Errorf("decode event: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "webhook-creds", Namespace: "default"},
		Data: map[string][]byte{
			"url":   []byte(srv.URL + "\n"),
			"token": []byte("super-secret-token\n"),
		},
	}

	d := NewDispatcher(newFakeReader(t, secret))
	exp := time.Date(2026, 6, 1, 13, 0, 0, 0, time.UTC)
	ev := sampleBanEvent(&exp)

	target := TargetConfig{
		Name:     "siem",
		Provider: ProviderGeneric,
		SecretRef: &SecretRef{
			Name:     "webhook-creds",
			URLKey:   "url",
			TokenKey: "token",
		},
		Headers: map[string]string{
			"X-Fail2Kube-Env": "prod",
		},
	}

	if err := d.Send(context.Background(), ev, target); err != nil {
		t.Fatalf("Send failed: %v", err)
	}

	if gotCT != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", gotCT)
	}
	if gotAuth != "Bearer super-secret-token" {
		t.Errorf("Authorization = %q, want Bearer super-secret-token", gotAuth)
	}
	if gotCustom != "prod" {
		t.Errorf("X-Fail2Kube-Env = %q, want prod", gotCustom)
	}
	if gotEvent.IP != ev.IP || gotEvent.PolicyName != ev.PolicyName || gotEvent.Country != "DE" || gotEvent.OffenseCount != 2 {
		t.Errorf("unexpected decoded event: %+v", gotEvent)
	}
	if gotEvent.ExpiresAt == nil || !gotEvent.ExpiresAt.Equal(exp) {
		t.Errorf("ExpiresAt = %v, want %v", gotEvent.ExpiresAt, exp)
	}
}

func TestDiscordProviderColorsAndFields(t *testing.T) {
	tests := []struct {
		name         string
		event        Event
		wantColor    int
		wantTitleSub string
		wantFields   map[string]string
		absentFields []string
	}{
		{
			name:         "ban permanent with country",
			event:        sampleBanEvent(nil),
			wantColor:    discordColorRed,
			wantTitleSub: "IP Banned: 203.0.113.42",
			wantFields: map[string]string{
				"IP":       "203.0.113.42",
				"Policy":   "default/nginx-auth",
				"Mode":     "NetworkPolicy",
				"Country":  "DE",
				"Offenses": "2",
				"Expires":  "Permanent",
				"Reason":   "5 failed logins in 2m",
			},
		},
		{
			name: "unban without country",
			event: Event{
				Type:       EventUnban,
				Timestamp:  time.Date(2026, 6, 1, 14, 0, 0, 0, time.UTC),
				Namespace:  "default",
				PolicyName: "nginx-auth",
				IP:         "198.51.100.7",
				Mode:       "DryRun",
				Reason:     "TTL expired",
			},
			wantColor:    discordColorGreen,
			wantTitleSub: "IP Unbanned: 198.51.100.7",
			wantFields: map[string]string{
				"IP":     "198.51.100.7",
				"Policy": "default/nginx-auth",
				"Mode":   "DryRun",
				"Reason": "TTL expired",
			},
			absentFields: []string{"Country", "Expires"},
		},
		{
			name: "maxBansReached",
			event: Event{
				Type:          EventMaxBansReached,
				Timestamp:     time.Date(2026, 6, 1, 15, 0, 0, 0, time.UTC),
				Namespace:     "ingress",
				PolicyName:    "public-api",
				Mode:          "NetworkPolicy",
				ActiveBans:    100,
				MaxActiveBans: 100,
				Reason:        "ban cap reached",
			},
			wantColor:    discordColorOrange,
			wantTitleSub: "Max Active Bans Reached: ingress/public-api",
			wantFields: map[string]string{
				"Policy":      "ingress/public-api",
				"Active Bans": "100/100",
				"Reason":      "ban cap reached",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var payload discordWebhookPayload
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Errorf("decode discord payload: %v", err)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer srv.Close()

			d := NewDispatcher(nil)
			err := d.Send(context.Background(), tc.event, TargetConfig{
				Name:     "discord-ops",
				Provider: ProviderDiscord,
				URL:      srv.URL,
			})
			if err != nil {
				t.Fatalf("Send failed: %v", err)
			}

			if len(payload.Embeds) != 1 {
				t.Fatalf("embeds len = %d, want 1", len(payload.Embeds))
			}
			embed := payload.Embeds[0]
			if embed.Color != tc.wantColor {
				t.Errorf("color = 0x%X, want 0x%X", embed.Color, tc.wantColor)
			}
			if !strings.Contains(embed.Title, tc.wantTitleSub) {
				t.Errorf("title = %q, want substring %q", embed.Title, tc.wantTitleSub)
			}
			gotFields := make(map[string]string, len(embed.Fields))
			for _, f := range embed.Fields {
				gotFields[f.Name] = f.Value
			}
			for k, want := range tc.wantFields {
				if got := gotFields[k]; got != want {
					t.Errorf("field %q = %q, want %q", k, got, want)
				}
			}
			for _, absent := range tc.absentFields {
				if _, exists := gotFields[absent]; exists {
					t.Errorf("field %q should be absent, got %q", absent, gotFields[absent])
				}
			}
		})
	}
}

func TestSlackProvider(t *testing.T) {
	var payload slackWebhookPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode slack payload: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher(nil)
	exp := time.Date(2026, 6, 1, 13, 0, 0, 0, time.UTC)
	ev := sampleBanEvent(&exp)

	if err := d.Send(context.Background(), ev, TargetConfig{
		Name:     "slack-sec",
		Provider: ProviderSlack,
		URL:      srv.URL,
	}); err != nil {
		t.Fatalf("Send failed: %v", err)
	}

	if !strings.Contains(payload.Text, "203.0.113.42") {
		t.Errorf("slack text = %q, want IP included", payload.Text)
	}
	if len(payload.Attachments) != 1 {
		t.Fatalf("attachments len = %d, want 1", len(payload.Attachments))
	}
	att := payload.Attachments[0]
	if att.Color != "#E74C3C" {
		t.Errorf("attachment color = %q, want #E74C3C", att.Color)
	}
	fields := make(map[string]string, len(att.Fields))
	for _, f := range att.Fields {
		fields[f.Title] = f.Value
	}
	if fields["IP"] != "203.0.113.42" || fields["Country"] != "DE" || fields["Expires"] != "2026-06-01T13:00:00Z" {
		t.Errorf("unexpected slack fields: %+v", fields)
	}
}

func TestNtfyProvider(t *testing.T) {
	var (
		gotTitle    string
		gotPriority string
		gotTags     string
		gotAuth     string
		gotBody     string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTitle = r.Header.Get("Title")
		gotPriority = r.Header.Get("Priority")
		gotTags = r.Header.Get("Tags")
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "ntfy-auth", Namespace: "ops"},
		Data:       map[string][]byte{"token": []byte("tk_ntfy_123")},
	}

	d := NewDispatcher(newFakeReader(t, secret))
	ev := sampleBanEvent(nil)

	err := d.Send(context.Background(), ev, TargetConfig{
		Name:     "ntfy-alerts",
		Provider: ProviderNtfy,
		URL:      srv.URL,
		SecretRef: &SecretRef{
			Namespace: "ops",
			Name:      "ntfy-auth",
			TokenKey:  "token",
		},
		Headers: map[string]string{
			"Priority": "urgent",
		},
	})
	if err != nil {
		t.Fatalf("Send failed: %v", err)
	}

	if !strings.Contains(gotTitle, "IP Banned: 203.0.113.42") {
		t.Errorf("Title = %q, want IP Banned", gotTitle)
	}
	if gotPriority != "urgent" {
		t.Errorf("Priority = %q, want custom override 'urgent'", gotPriority)
	}
	if gotTags != "rotating_light,shield" {
		t.Errorf("Tags = %q, want rotating_light,shield", gotTags)
	}
	if gotAuth != "Bearer tk_ntfy_123" {
		t.Errorf("Authorization = %q, want Bearer tk_ntfy_123", gotAuth)
	}
	for _, want := range []string{"IP: 203.0.113.42", "Policy: default/nginx-auth", "Expires: Permanent", "Country: DE"} {
		if !strings.Contains(gotBody, want) {
			t.Errorf("ntfy body missing %q:\n%s", want, gotBody)
		}
	}
}

func TestPushoverProvider(t *testing.T) {
	var got pushoverPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode pushover payload: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "pushover-creds", Namespace: "default"},
		Data: map[string][]byte{
			"token": []byte("app-token-xyz"),
			"user":  []byte("user-key-abc"),
		},
	}

	d := NewDispatcher(newFakeReader(t, secret))
	ev := Event{
		Type:          EventMaxBansReached,
		Timestamp:     time.Date(2026, 6, 1, 15, 0, 0, 0, time.UTC),
		Namespace:     "default",
		PolicyName:    "ssh-guard",
		ActiveBans:    50,
		MaxActiveBans: 50,
		Reason:        "max bans reached",
	}

	err := d.Send(context.Background(), ev, TargetConfig{
		Name:     "pushover-oncall",
		Provider: ProviderPushover,
		URL:      srv.URL,
		SecretRef: &SecretRef{
			Name:     "pushover-creds",
			TokenKey: "token",
			UserKey:  "user",
		},
	})
	if err != nil {
		t.Fatalf("Send failed: %v", err)
	}

	if got.Token != "app-token-xyz" || got.User != "user-key-abc" {
		t.Errorf("unexpected credentials: token=%q user=%q", got.Token, got.User)
	}
	if got.Priority != 1 {
		t.Errorf("priority = %d, want 1 for maxBansReached", got.Priority)
	}
	if !strings.Contains(got.Title, "Max Active Bans Reached") {
		t.Errorf("title = %q, want Max Active Bans Reached", got.Title)
	}
	if !strings.Contains(got.Message, "Active Bans: 50/50") {
		t.Errorf("message = %q, want Active Bans: 50/50", got.Message)
	}

	// Verify default Pushover API URL is used when URL is omitted.
	req, err := buildPushoverRequest(context.Background(), ev, resolvedCredentials{
		Token: "app-token-xyz",
		User:  "user-key-abc",
	})
	if err != nil {
		t.Fatalf("buildPushoverRequest with default URL: %v", err)
	}
	if req.URL.String() != DefaultPushoverURL {
		t.Errorf("default pushover URL = %q, want %q", req.URL.String(), DefaultPushoverURL)
	}
}

func TestSecretRefErrors(t *testing.T) {
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "partial", Namespace: "default"},
		Data:       map[string][]byte{"url": []byte("https://example.invalid")},
	}
	ev := sampleBanEvent(nil)

	t.Run("missing reader", func(t *testing.T) {
		d := NewDispatcher(nil)
		err := d.Send(context.Background(), ev, TargetConfig{
			Name:      "t",
			Provider:  ProviderGeneric,
			SecretRef: &SecretRef{Name: "partial", URLKey: "url"},
		})
		if err == nil {
			t.Fatal("expected error when reader is nil")
		}
	})

	t.Run("missing secret", func(t *testing.T) {
		d := NewDispatcher(newFakeReader(t))
		err := d.Send(context.Background(), ev, TargetConfig{
			Name:      "t",
			Provider:  ProviderGeneric,
			SecretRef: &SecretRef{Name: "does-not-exist", URLKey: "url"},
		})
		if err == nil {
			t.Fatal("expected error for missing secret")
		}
	})

	t.Run("missing key in secret", func(t *testing.T) {
		d := NewDispatcher(newFakeReader(t, secret))
		err := d.Send(context.Background(), ev, TargetConfig{
			Name:      "t",
			Provider:  ProviderGeneric,
			SecretRef: &SecretRef{Name: "partial", URLKey: "url", TokenKey: "missing-token"},
		})
		if err == nil {
			t.Fatal("expected error for missing token key")
		}
	})
}

func TestEventFilteringAndHTTPFailureResilience(t *testing.T) {
	var (
		banOnlyHits atomic.Int32
		allHits     atomic.Int32
		failHits    atomic.Int32
	)

	banOnlySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		banOnlyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer banOnlySrv.Close()

	allSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer allSrv.Close()

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		failHits.Add(1)
		http.Error(w, "upstream exploded", http.StatusInternalServerError)
	}))
	defer failSrv.Close()

	// Synchronous Send should return error on non-2xx.
	d := NewDispatcher(nil, WithWorkers(2), WithQueueSize(16))
	if err := d.Send(context.Background(), sampleBanEvent(nil), TargetConfig{
		Name:     "failing",
		Provider: ProviderGeneric,
		URL:      failSrv.URL,
	}); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("expected HTTP 500 error, got: %v", err)
	}
	failHits.Store(0)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- d.Start(ctx)
	}()

	targets := []TargetConfig{
		{Name: "failing", Provider: ProviderGeneric, URL: failSrv.URL},
		{Name: "ban-only", Provider: ProviderGeneric, URL: banOnlySrv.URL, Events: []EventType{EventBan}},
		{Name: "all-events", Provider: ProviderGeneric, URL: allSrv.URL},
	}

	d.Notify(sampleBanEvent(nil), targets)
	d.Notify(Event{Type: EventUnban, Namespace: "default", PolicyName: "nginx-auth", IP: "203.0.113.42"}, targets)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if failHits.Load() == 2 && banOnlyHits.Load() == 1 && allHits.Load() == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Dispatcher.Start did not shut down cleanly after context cancellation")
	}

	if failHits.Load() != 2 {
		t.Errorf("failHits = %d, want 2", failHits.Load())
	}
	if banOnlyHits.Load() != 1 {
		t.Errorf("banOnlyHits = %d, want 1 (only EventBan)", banOnlyHits.Load())
	}
	if allHits.Load() != 2 {
		t.Errorf("allHits = %d, want 2 (ban + unban)", allHits.Load())
	}
}

func TestFullQueueDropsWithoutBlocking(t *testing.T) {
	// Do not start workers so queue fills deterministically.
	d := NewDispatcher(nil, WithQueueSize(2))
	targets := []TargetConfig{{Name: "t", Provider: ProviderGeneric, URL: "http://127.0.0.1:1"}}

	done := make(chan struct{})
	go func() {
		for i := 0; i < 20; i++ {
			d.Notify(sampleBanEvent(nil), targets)
		}
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("Notify blocked when queue was full")
	}

	if got := len(d.queue); got != 2 {
		t.Errorf("queued items = %d, want 2", got)
	}
}

func TestStartCleanShutdownCancelsInFlightAndRaceFree(t *testing.T) {
	var (
		received atomic.Int32
		wg       sync.WaitGroup
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher(nil, WithWorkers(4), WithQueueSize(64))
	ctx, cancel := context.WithCancel(context.Background())
	startDone := make(chan error, 1)
	go func() {
		startDone <- d.Start(ctx)
	}()

	targets := []TargetConfig{{Name: "fast", Provider: ProviderGeneric, URL: srv.URL}}
	const total = 24
	wg.Add(total)
	for i := 0; i < total; i++ {
		go func() {
			defer wg.Done()
			d.Notify(sampleBanEvent(nil), targets)
		}()
	}
	wg.Wait()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && received.Load() < total {
		time.Sleep(10 * time.Millisecond)
	}
	if received.Load() != total {
		t.Errorf("received = %d, want %d", received.Load(), total)
	}

	cancel()
	select {
	case err := <-startDone:
		if err != nil {
			t.Fatalf("Start returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Start did not exit promptly on cancel")
	}
}
