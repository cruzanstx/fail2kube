package detector

import (
	"context"
	"encoding/json"
	"fmt"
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
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
)

func newTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("AddToScheme: %v", err)
	}
	return scheme
}

func newFakeClientWithIndex(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	scheme := newTestScheme(t)
	return fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objs...).
		WithIndex(&v1alpha1.BannedIP{}, ".spec.policyName", func(rawObj client.Object) []string {
			ban := rawObj.(*v1alpha1.BannedIP)
			if ban.Spec.PolicyName == "" {
				return nil
			}
			return []string{ban.Spec.PolicyName}
		}).
		Build()
}

func TestPodTailerEnsureBannedIPCreateExtendAndRecidive(t *testing.T) {
	ctx := context.Background()
	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "demo-policy",
			Namespace: "default",
		},
		Spec: v1alpha1.BanPolicySpec{
			Detection: v1alpha1.DetectionSpec{
				Pattern: `failed login from (?P<ip>\S+)`,
			},
			Threshold: v1alpha1.ThresholdSpec{
				MaxRetry:    3,
				FindTime:    metav1.Duration{Duration: 30 * time.Second},
				BanDuration: metav1.Duration{Duration: 1 * time.Minute},
				Increment: &v1alpha1.BanIncrementSpec{
					Enabled:        true,
					Multiplier:     2,
					MaxBanDuration: metav1.Duration{Duration: 10 * time.Minute},
					RecidiveWindow: metav1.Duration{Duration: 1 * time.Hour},
				},
			},
			MaxActiveBans: 10,
		},
	}

	fc := newFakeClientWithIndex(t, policy)
	rec := record.NewFakeRecorder(10)
	win, err := NewSlidingWindow(3, 30*time.Second, nil)
	if err != nil {
		t.Fatalf("NewSlidingWindow: %v", err)
	}

	tailer := &PodTailer{
		Client:   fc,
		Policy:   policy,
		Window:   win,
		Recorder: rec,
	}

	t0 := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	if err := tailer.ensureBannedIP(ctx, "203.0.113.42", 3, t0); err != nil {
		t.Fatalf("ensureBannedIP offense 1: %v", err)
	}

	banName := bannedIPResourceName(policy.Name, "203.0.113.42")
	var ban v1alpha1.BannedIP
	if err := fc.Get(ctx, types.NamespacedName{Name: banName, Namespace: "default"}, &ban); err != nil {
		t.Fatalf("Get created BannedIP: %v", err)
	}

	if ban.Spec.IP != "203.0.113.42" {
		t.Errorf("IP=%q, want 203.0.113.42", ban.Spec.IP)
	}
	if ban.Spec.Source != v1alpha1.BanSourceDetected {
		t.Errorf("Source=%q, want %q", ban.Spec.Source, v1alpha1.BanSourceDetected)
	}
	if ban.Spec.OffenseCount != 1 {
		t.Errorf("OffenseCount=%d, want 1", ban.Spec.OffenseCount)
	}
	if ban.Spec.ExpiresAt == nil || !ban.Spec.ExpiresAt.Time.Equal(t0.Add(1*time.Minute)) {
		t.Errorf("ExpiresAt=%v, want %v", ban.Spec.ExpiresAt, t0.Add(1*time.Minute))
	}

	// Simulate TTL expiry deletion, then repeat offense triggers recidive escalation (2m, OffenseCount=2).
	if err := fc.Delete(ctx, &ban); err != nil {
		t.Fatalf("Delete expired BannedIP: %v", err)
	}

	t1 := t0.Add(2 * time.Minute)
	if err := tailer.ensureBannedIP(ctx, "203.0.113.42", 3, t1); err != nil {
		t.Fatalf("ensureBannedIP offense 2: %v", err)
	}

	var ban2 v1alpha1.BannedIP
	if err := fc.Get(ctx, types.NamespacedName{Name: banName, Namespace: "default"}, &ban2); err != nil {
		t.Fatalf("Get escalated BannedIP: %v", err)
	}
	if ban2.Spec.OffenseCount != 2 {
		t.Errorf("OffenseCount=%d, want 2", ban2.Spec.OffenseCount)
	}
	if ban2.Spec.ExpiresAt == nil || !ban2.Spec.ExpiresAt.Time.Equal(t1.Add(2*time.Minute)) {
		t.Errorf("ExpiresAt=%v, want %v", ban2.Spec.ExpiresAt, t1.Add(2*time.Minute))
	}
	if !strings.Contains(ban2.Spec.Reason, "escalated") {
		t.Errorf("Reason=%q, expected escalated note", ban2.Spec.Reason)
	}

	select {
	case ev := <-rec.Events:
		if !strings.Contains(ev, "BanEscalated") {
			t.Errorf("expected BanEscalated event, got %q", ev)
		}
	default:
		t.Error("expected BanEscalated event on recorder")
	}
}

func TestPodTailerMaxActiveBansAndPermanentManualPreserved(t *testing.T) {
	ctx := context.Background()
	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "cap-policy",
			Namespace: "default",
		},
		Spec: v1alpha1.BanPolicySpec{
			Detection: v1alpha1.DetectionSpec{
				Pattern: `failed login from (?P<ip>\S+)`,
			},
			Threshold: v1alpha1.ThresholdSpec{
				MaxRetry:    2,
				FindTime:    metav1.Duration{Duration: 30 * time.Second},
				BanDuration: metav1.Duration{Duration: 1 * time.Minute},
			},
			MaxActiveBans: 1,
		},
	}

	existingManualName := bannedIPResourceName(policy.Name, "198.51.100.1")
	manualBan := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{
			Name:      existingManualName,
			Namespace: "default",
		},
		Spec: v1alpha1.BannedIPSpec{
			IP:           "198.51.100.1",
			PolicyName:   policy.Name,
			ExpiresAt:    nil, // permanent manual ban
			Source:       v1alpha1.BanSourceManual,
			OffenseCount: 1,
		},
	}

	fc := newFakeClientWithIndex(t, policy, manualBan)
	rec := record.NewFakeRecorder(10)
	win, err := NewSlidingWindow(2, 30*time.Second, nil)
	if err != nil {
		t.Fatalf("NewSlidingWindow: %v", err)
	}

	tailer := &PodTailer{
		Client:   fc,
		Policy:   policy,
		Window:   win,
		Recorder: rec,
	}

	now := time.Now().UTC()

	// Creating a brand new IP must be rejected because maxActiveBans=1 is reached.
	if err := tailer.ensureBannedIP(ctx, "203.0.113.99", 2, now); err == nil {
		t.Fatal("expected maxActiveBans error for new IP")
	}
	select {
	case ev := <-rec.Events:
		if !strings.Contains(ev, "MaxBansReached") {
			t.Errorf("expected MaxBansReached event, got %q", ev)
		}
	default:
		t.Error("expected MaxBansReached event on recorder")
	}

	// Updating the existing manual permanent ban must succeed AND keep ExpiresAt == nil.
	if err := tailer.ensureBannedIP(ctx, "198.51.100.1", 2, now); err != nil {
		t.Fatalf("expected updating existing manual ban to succeed: %v", err)
	}
	var updated v1alpha1.BannedIP
	if err := fc.Get(ctx, types.NamespacedName{Name: existingManualName, Namespace: "default"}, &updated); err != nil {
		t.Fatalf("Get manual ban: %v", err)
	}
	if updated.Spec.ExpiresAt != nil {
		t.Errorf("expected permanent manual ban ExpiresAt to remain nil, got %v", updated.Spec.ExpiresAt)
	}
}

func newTestKubeClient(t *testing.T, handler http.Handler) kubernetes.Interface {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	kc, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL})
	if err != nil {
		t.Fatalf("kubernetes.NewForConfig: %v", err)
	}
	return kc
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestParseTimestampedLogLine(t *testing.T) {
	ts, content, ok := parseTimestampedLogLine(`2026-05-10T12:00:01.123456789Z failed login from 203.0.113.1`)
	if !ok {
		t.Fatal("expected RFC3339Nano timestamp to parse")
	}
	wantTS := time.Date(2026, 5, 10, 12, 0, 1, 123456789, time.UTC)
	if !ts.Equal(wantTS) {
		t.Errorf("ts=%v, want %v", ts, wantTS)
	}
	if content != "failed login from 203.0.113.1" {
		t.Errorf("content=%q, want %q", content, "failed login from 203.0.113.1")
	}

	// Timezone offset and leading space preservation in raw content.
	ts2, content2, ok := parseTimestampedLogLine(`2026-05-10T14:00:01.5+02:00   indented`)
	if !ok || !ts2.Equal(time.Date(2026, 5, 10, 12, 0, 1, 500000000, time.UTC)) {
		t.Fatalf("unexpected tz parse: ok=%v ts=%v", ok, ts2)
	}
	if content2 != "  indented" {
		t.Errorf("content2=%q, want %q", content2, "  indented")
	}

	// Timestamp-only empty log line.
	ts3, content3, ok := parseTimestampedLogLine(`2026-05-10T12:00:01Z`)
	if !ok || ts3.IsZero() || content3 != "" {
		t.Errorf("timestamp-only parse: ok=%v ts=%v content=%q", ok, ts3, content3)
	}

	// Non-timestamped line falls back cleanly.
	_, rawContent, ok := parseTimestampedLogLine(`plain log line without timestamp`)
	if ok || rawContent != "plain log line without timestamp" {
		t.Errorf("fallback parse: ok=%v content=%q", ok, rawContent)
	}
}

func TestLineDeduper(t *testing.T) {
	d := newLineDeduper(3)
	t1 := time.Date(2026, 5, 10, 12, 0, 1, 100000000, time.UTC)
	t2 := time.Date(2026, 5, 10, 12, 0, 1, 500000000, time.UTC)
	t3 := time.Date(2026, 5, 10, 12, 0, 2, 0, time.UTC)

	if !d.Accept(t1, "line-a") {
		t.Fatal("expected first line to be accepted")
	}
	if !d.Accept(t2, "line-b") {
		t.Fatal("expected newer timestamp line to be accepted")
	}
	// Strictly older timestamp (replayed from boundary second) must be dropped.
	if d.Accept(t1, "line-a") {
		t.Fatal("expected older timestamp line to be dropped")
	}
	// Exact duplicate at lastTS must be dropped.
	if d.Accept(t2, "line-b") {
		t.Fatal("expected duplicate at same timestamp to be dropped")
	}
	// Distinct content at the exact same lastTS must be accepted.
	if !d.Accept(t2, "line-c") {
		t.Fatal("expected distinct content at same timestamp to be accepted")
	}
	if !d.Accept(t2, "line-d") {
		t.Fatal("expected 3rd distinct content at same timestamp to be accepted")
	}
	// Bounded eviction (maxEntries=3): adding 4th distinct line at t2 evicts oldest ("line-b").
	if !d.Accept(t2, "line-e") {
		t.Fatal("expected 4th distinct content at same timestamp to be accepted")
	}
	if len(d.seenAtLast) != 3 {
		t.Errorf("seenAtLast len=%d, want 3 (bounded)", len(d.seenAtLast))
	}
	// Genuinely new repeated line at a later timestamp MUST be accepted.
	if !d.Accept(t3, "line-b") {
		t.Fatal("expected repeated content at later timestamp to be accepted")
	}
	if len(d.seenAtLast) != 1 {
		t.Errorf("seenAtLast len=%d after timestamp advance, want 1", len(d.seenAtLast))
	}
}

func TestPodTailerMultiContainerFanOut(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "multi-pod",
			Namespace: "default",
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "app"},
				{Name: "sidecar"},
			},
		},
	}

	var mu sync.Mutex
	seenContainers := make(map[string]int)
	var podGetCalls atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces/default/pods/multi-pod", func(w http.ResponseWriter, r *http.Request) {
		podGetCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(pod)
	})
	mux.HandleFunc("/api/v1/namespaces/default/pods/multi-pod/log", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("timestamps") != "true" {
			t.Errorf("expected timestamps=true, got %q", q.Get("timestamps"))
		}
		if q.Get("follow") != "true" {
			t.Errorf("expected follow=true, got %q", q.Get("follow"))
		}
		container := q.Get("container")

		mu.Lock()
		seenContainers[container]++
		callNum := seenContainers[container]
		mu.Unlock()

		w.Header().Set("Content-Type", "text/plain")
		flusher, _ := w.(http.Flusher)

		if callNum == 1 {
			switch container {
			case "app":
				fmt.Fprintln(w, "2026-05-10T12:00:01.100000000Z failed login from 203.0.113.10")
			case "sidecar":
				fmt.Fprintln(w, "2026-05-10T12:00:01.200000000Z failed login from 203.0.113.10")
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		// Hold stream open until client cancels ctx.
		<-r.Context().Done()
	})

	kc := newTestKubeClient(t, mux)
	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "multi-policy",
			Namespace: "default",
		},
		Spec: v1alpha1.BanPolicySpec{
			Detection: v1alpha1.DetectionSpec{
				Pattern: `failed login from (?P<ip>\S+)`,
				// ContainerName intentionally empty -> tail all containers.
			},
			Threshold: v1alpha1.ThresholdSpec{
				MaxRetry:    2,
				FindTime:    metav1.Duration{Duration: 1 * time.Minute},
				BanDuration: metav1.Duration{Duration: 5 * time.Minute},
			},
		},
	}

	fc := newFakeClientWithIndex(t, policy)
	ext, err := NewExtractorFromSpec(policy.Spec.Detection)
	if err != nil {
		t.Fatalf("NewExtractorFromSpec: %v", err)
	}
	win, err := NewSlidingWindow(2, 1*time.Minute, nil)
	if err != nil {
		t.Fatalf("NewSlidingWindow: %v", err)
	}

	tailer := &PodTailer{
		KubeClient:     kc,
		Client:         fc,
		Policy:         policy,
		Extractor:      ext,
		Window:         win,
		initialBackoff: 5 * time.Millisecond,
		maxBackoff:     20 * time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tailer.Run(ctx, "multi-pod")
	}()

	banKey := types.NamespacedName{
		Name:      bannedIPResourceName(policy.Name, "203.0.113.10"),
		Namespace: "default",
	}
	waitForCondition(t, 3*time.Second, "BannedIP from multi-container fan-out", func() bool {
		var ban v1alpha1.BannedIP
		return fc.Get(context.Background(), banKey, &ban) == nil
	})

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("PodTailer.Run did not exit cleanly after context cancellation")
	}

	if podGetCalls.Load() != 1 {
		t.Errorf("expected 1 pod Get call, got %d", podGetCalls.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if seenContainers["app"] == 0 || seenContainers["sidecar"] == 0 {
		t.Errorf("expected both app and sidecar containers to be tailed, got %v", seenContainers)
	}
}

func TestPodTailerSingleContainerWhenSpecified(t *testing.T) {
	var mu sync.Mutex
	seenContainers := make(map[string]int)
	var podGetCalls atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces/default/pods/multi-pod", func(w http.ResponseWriter, r *http.Request) {
		podGetCalls.Add(1)
		http.Error(w, "should not fetch pod when ContainerName is set", http.StatusInternalServerError)
	})
	mux.HandleFunc("/api/v1/namespaces/default/pods/multi-pod/log", func(w http.ResponseWriter, r *http.Request) {
		container := r.URL.Query().Get("container")
		mu.Lock()
		seenContainers[container]++
		mu.Unlock()

		w.Header().Set("Content-Type", "text/plain")
		flusher, _ := w.(http.Flusher)
		fmt.Fprintln(w, "2026-05-10T12:00:01.100000000Z failed login from 203.0.113.20")
		if flusher != nil {
			flusher.Flush()
		}
		<-r.Context().Done()
	})

	kc := newTestKubeClient(t, mux)
	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "single-policy",
			Namespace: "default",
		},
		Spec: v1alpha1.BanPolicySpec{
			Detection: v1alpha1.DetectionSpec{
				ContainerName: "app",
				Pattern:       `failed login from (?P<ip>\S+)`,
			},
			Threshold: v1alpha1.ThresholdSpec{
				MaxRetry:    1,
				FindTime:    metav1.Duration{Duration: 1 * time.Minute},
				BanDuration: metav1.Duration{Duration: 5 * time.Minute},
			},
		},
	}

	fc := newFakeClientWithIndex(t, policy)
	ext, err := NewExtractorFromSpec(policy.Spec.Detection)
	if err != nil {
		t.Fatalf("NewExtractorFromSpec: %v", err)
	}
	win, err := NewSlidingWindow(1, 1*time.Minute, nil)
	if err != nil {
		t.Fatalf("NewSlidingWindow: %v", err)
	}

	tailer := &PodTailer{
		KubeClient:     kc,
		Client:         fc,
		Policy:         policy,
		Extractor:      ext,
		Window:         win,
		initialBackoff: 5 * time.Millisecond,
		maxBackoff:     20 * time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tailer.Run(ctx, "multi-pod")
	}()

	banKey := types.NamespacedName{
		Name:      bannedIPResourceName(policy.Name, "203.0.113.20"),
		Namespace: "default",
	}
	waitForCondition(t, 3*time.Second, "BannedIP from single container", func() bool {
		var ban v1alpha1.BannedIP
		return fc.Get(context.Background(), banKey, &ban) == nil
	})

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("PodTailer.Run did not exit cleanly after context cancellation")
	}

	if podGetCalls.Load() != 0 {
		t.Errorf("expected 0 pod Get calls when ContainerName is specified, got %d", podGetCalls.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seenContainers) != 1 || seenContainers["app"] == 0 {
		t.Errorf("expected only container 'app' to be tailed, got %v", seenContainers)
	}
}

func TestPodTailerDeduplicatesAcrossReconnectsAndRestarts(t *testing.T) {
	var streamNum atomic.Int32
	var secondSinceTime atomic.Value
	allowThirdStream := make(chan struct{})
	secondStreamDone := make(chan struct{})

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces/default/pods/app-pod/log", func(w http.ResponseWriter, r *http.Request) {
		n := streamNum.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		flusher, _ := w.(http.Flusher)

		switch n {
		case 1:
			// Initial stream emits 2 hits in the same second, then drops (network blip / restart).
			fmt.Fprintln(w, "2026-05-10T12:00:01.100000000Z failed login from 203.0.113.55")
			fmt.Fprintln(w, "2026-05-10T12:00:01.500000000Z failed login from 203.0.113.55")
			if flusher != nil {
				flusher.Flush()
			}
			return
		case 2:
			// Reconnect with 1-second SinceTime replays both boundary-second lines.
			secondSinceTime.Store(r.URL.Query().Get("sinceTime"))
			fmt.Fprintln(w, "2026-05-10T12:00:01.100000000Z failed login from 203.0.113.55")
			fmt.Fprintln(w, "2026-05-10T12:00:01.500000000Z failed login from 203.0.113.55")
			if flusher != nil {
				flusher.Flush()
			}
			close(secondStreamDone)
			// Hold until test verifies no premature ban, then close to trigger 3rd stream.
			select {
			case <-allowThirdStream:
			case <-r.Context().Done():
			}
			return
		case 3:
			// Restarted container emits a genuinely new repeated line at a later timestamp.
			fmt.Fprintln(w, "2026-05-10T12:00:02.000000000Z failed login from 203.0.113.55")
			if flusher != nil {
				flusher.Flush()
			}
			<-r.Context().Done()
			return
		default:
			<-r.Context().Done()
		}
	})

	kc := newTestKubeClient(t, mux)
	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "dedup-policy",
			Namespace: "default",
		},
		Spec: v1alpha1.BanPolicySpec{
			Detection: v1alpha1.DetectionSpec{
				ContainerName: "app",
				Pattern:       `failed login from (?P<ip>\S+)`,
			},
			Threshold: v1alpha1.ThresholdSpec{
				MaxRetry:    3,
				FindTime:    metav1.Duration{Duration: 1 * time.Minute},
				BanDuration: metav1.Duration{Duration: 5 * time.Minute},
			},
		},
	}

	fc := newFakeClientWithIndex(t, policy)
	ext, err := NewExtractorFromSpec(policy.Spec.Detection)
	if err != nil {
		t.Fatalf("NewExtractorFromSpec: %v", err)
	}
	win, err := NewSlidingWindow(3, 1*time.Minute, nil)
	if err != nil {
		t.Fatalf("NewSlidingWindow: %v", err)
	}

	tailer := &PodTailer{
		KubeClient:     kc,
		Client:         fc,
		Policy:         policy,
		Extractor:      ext,
		Window:         win,
		initialBackoff: 5 * time.Millisecond,
		maxBackoff:     20 * time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tailer.Run(ctx, "app-pod")
	}()

	select {
	case <-secondStreamDone:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for second (reconnect) stream")
	}

	// Give scanner a brief moment to process both replayed lines from stream 2.
	time.Sleep(50 * time.Millisecond)

	banKey := types.NamespacedName{
		Name:      bannedIPResourceName(policy.Name, "203.0.113.55"),
		Namespace: "default",
	}
	var premature v1alpha1.BannedIP
	if err := fc.Get(context.Background(), banKey, &premature); err == nil {
		t.Fatal("expected replayed boundary-second lines to be deduplicated, but BannedIP was prematurely created")
	}
	if gotSince, _ := secondSinceTime.Load().(string); gotSince != "2026-05-10T12:00:01Z" {
		t.Errorf("second stream sinceTime=%q, want %q", gotSince, "2026-05-10T12:00:01Z")
	}

	// Allow stream 2 to close so stream 3 delivers the 3rd genuine hit at a later timestamp.
	close(allowThirdStream)

	waitForCondition(t, 3*time.Second, "BannedIP after 3rd genuine hit", func() bool {
		var ban v1alpha1.BannedIP
		return fc.Get(context.Background(), banKey, &ban) == nil
	})

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("PodTailer.Run did not exit cleanly after context cancellation")
	}
}

func TestPodTailerTimestampStrippingWithPresetsIgnoreJSONAndProxyHops(t *testing.T) {
	t.Run("anchored preset http-401 with ignorePatterns", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/api/v1/namespaces/default/pods/web-pod/log", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			flusher, _ := w.(http.Flusher)
			// Ignored healthz 401 (should NOT count).
			fmt.Fprintln(w, `2026-05-10T12:00:01.100000000Z 203.0.113.70 - - [10/May/2026:12:00:01 +0000] "GET /healthz HTTP/1.1" 401 0`)
			// Genuine 401 matching ^-anchored http-401 preset.
			fmt.Fprintln(w, `2026-05-10T12:00:01.200000000Z 203.0.113.70 - - [10/May/2026:12:00:01 +0000] "GET /secret HTTP/1.1" 401 0`)
			if flusher != nil {
				flusher.Flush()
			}
			<-r.Context().Done()
		})

		kc := newTestKubeClient(t, mux)
		policy := &v1alpha1.BanPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "preset-policy", Namespace: "default"},
			Spec: v1alpha1.BanPolicySpec{
				Detection: v1alpha1.DetectionSpec{
					ContainerName: "nginx",
					Preset:        "http-401",
				},
				Threshold: v1alpha1.ThresholdSpec{
					MaxRetry:    1,
					FindTime:    metav1.Duration{Duration: 1 * time.Minute},
					BanDuration: metav1.Duration{Duration: 5 * time.Minute},
				},
			},
		}
		fc := newFakeClientWithIndex(t, policy)
		ext, err := NewExtractorFromSpec(policy.Spec.Detection)
		if err != nil {
			t.Fatalf("NewExtractorFromSpec: %v", err)
		}
		win, err := NewSlidingWindow(1, 1*time.Minute, nil)
		if err != nil {
			t.Fatalf("NewSlidingWindow: %v", err)
		}
		tailer := &PodTailer{
			KubeClient:     kc,
			Client:         fc,
			Policy:         policy,
			Extractor:      ext,
			Window:         win,
			initialBackoff: 5 * time.Millisecond,
			maxBackoff:     20 * time.Millisecond,
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			tailer.Run(ctx, "web-pod")
		}()

		banKey := types.NamespacedName{
			Name:      bannedIPResourceName(policy.Name, "203.0.113.70"),
			Namespace: "default",
		}
		waitForCondition(t, 3*time.Second, "BannedIP from anchored preset", func() bool {
			var ban v1alpha1.BannedIP
			return fc.Get(context.Background(), banKey, &ban) == nil
		})

		cancel()
		<-done
	})

	t.Run("JSON ipField with trustedProxyHops", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/api/v1/namespaces/default/pods/api-pod/log", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			flusher, _ := w.(http.Flusher)
			fmt.Fprintln(w, `2026-05-10T12:00:01.300000000Z {"level":"warn","msg":"auth_failed","xff":"198.51.100.88, 10.0.0.5"}`)
			if flusher != nil {
				flusher.Flush()
			}
			<-r.Context().Done()
		})

		kc := newTestKubeClient(t, mux)
		policy := &v1alpha1.BanPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "json-policy", Namespace: "default"},
			Spec: v1alpha1.BanPolicySpec{
				Detection: v1alpha1.DetectionSpec{
					ContainerName:    "api",
					Pattern:          `"auth_failed"`,
					IPField:          "xff",
					TrustedProxyHops: 1,
				},
				Threshold: v1alpha1.ThresholdSpec{
					MaxRetry:    1,
					FindTime:    metav1.Duration{Duration: 1 * time.Minute},
					BanDuration: metav1.Duration{Duration: 5 * time.Minute},
				},
			},
		}
		fc := newFakeClientWithIndex(t, policy)
		ext, err := NewExtractorFromSpec(policy.Spec.Detection)
		if err != nil {
			t.Fatalf("NewExtractorFromSpec: %v", err)
		}
		win, err := NewSlidingWindow(1, 1*time.Minute, nil)
		if err != nil {
			t.Fatalf("NewSlidingWindow: %v", err)
		}
		tailer := &PodTailer{
			KubeClient:     kc,
			Client:         fc,
			Policy:         policy,
			Extractor:      ext,
			Window:         win,
			initialBackoff: 5 * time.Millisecond,
			maxBackoff:     20 * time.Millisecond,
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			tailer.Run(ctx, "api-pod")
		}()

		banKey := types.NamespacedName{
			Name:      bannedIPResourceName(policy.Name, "198.51.100.88"),
			Namespace: "default",
		}
		waitForCondition(t, 3*time.Second, "BannedIP from JSON ipField + trustedProxyHops", func() bool {
			var ban v1alpha1.BannedIP
			return fc.Get(context.Background(), banKey, &ban) == nil
		})

		cancel()
		<-done
	})
}

func TestPodTailerGeoInstantBanMultiplierAndCountry(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces/default/pods/edge-pod/log", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		flusher, _ := w.(http.Flusher)
		// 1. Allowlisted IP from denied country -> must NOT be banned
		fmt.Fprintln(w, `2026-05-10T12:00:01.100000000Z {"msg":"auth_failed","ip":"10.0.0.9","cf_ipcountry":"CN"}`)
		// 2. Non-denied country (US) with 1 strike (maxRetry=5) -> must NOT be banned
		fmt.Fprintln(w, `2026-05-10T12:00:01.200000000Z {"msg":"auth_failed","ip":"198.51.100.10","cf_ipcountry":"US"}`)
		// 3. Denied country (CN) with 1 strike -> InstantBan=true triggers immediately with 4x multiplier (capped at MaxBanDuration=30m)
		fmt.Fprintln(w, `2026-05-10T12:00:01.300000000Z {"msg":"auth_failed","ip":"203.0.113.77","cf_ipcountry":"CN"}`)
		if flusher != nil {
			flusher.Flush()
		}
		<-r.Context().Done()
	})

	kc := newTestKubeClient(t, mux)
	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "geo-policy", Namespace: "default"},
		Spec: v1alpha1.BanPolicySpec{
			Detection: v1alpha1.DetectionSpec{
				ContainerName: "edge",
				Pattern:       `"auth_failed"`,
				IPField:       "ip",
				Geo: &v1alpha1.GeoSpec{
					CountryField:          "cf_ipcountry",
					DenyCountries:         []string{"CN"},
					InstantBan:            true,
					BanDurationMultiplier: 4,
				},
			},
			Threshold: v1alpha1.ThresholdSpec{
				MaxRetry:    5,
				FindTime:    metav1.Duration{Duration: 5 * time.Minute},
				BanDuration: metav1.Duration{Duration: 10 * time.Minute},
				Increment: &v1alpha1.BanIncrementSpec{
					Enabled:        true,
					Multiplier:     2,
					MaxBanDuration: metav1.Duration{Duration: 30 * time.Minute},
					RecidiveWindow: metav1.Duration{Duration: 1 * time.Hour},
				},
			},
			Allowlist:     []string{"10.0.0.0/8"},
			MaxActiveBans: 10,
		},
	}

	fc := newFakeClientWithIndex(t, policy)
	ext, err := NewExtractorFromSpec(policy.Spec.Detection)
	if err != nil {
		t.Fatalf("NewExtractorFromSpec: %v", err)
	}
	win, err := NewSlidingWindow(5, 5*time.Minute, policy.Spec.Allowlist)
	if err != nil {
		t.Fatalf("NewSlidingWindow: %v", err)
	}
	geoEval, err := NewGeoEvaluator(GeoConfig{
		CountryField:          policy.Spec.Detection.Geo.CountryField,
		DenyCountries:         policy.Spec.Detection.Geo.DenyCountries,
		InstantBan:            policy.Spec.Detection.Geo.InstantBan,
		BanDurationMultiplier: policy.Spec.Detection.Geo.BanDurationMultiplier,
	})
	if err != nil {
		t.Fatalf("NewGeoEvaluator: %v", err)
	}

	tailer := &PodTailer{
		KubeClient:     kc,
		Client:         fc,
		Policy:         policy,
		Extractor:      ext,
		Window:         win,
		Geo:            geoEval,
		initialBackoff: 5 * time.Millisecond,
		maxBackoff:     20 * time.Millisecond,
	}
	defer func() { _ = tailer.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tailer.Run(ctx, "edge-pod")
	}()

	deniedKey := types.NamespacedName{
		Name:      BannedIPResourceName(policy.Name, "203.0.113.77"),
		Namespace: "default",
	}
	waitForCondition(t, 3*time.Second, "geo instant-ban BannedIP created", func() bool {
		var ban v1alpha1.BannedIP
		return fc.Get(context.Background(), deniedKey, &ban) == nil
	})

	cancel()
	<-done

	var ban v1alpha1.BannedIP
	if err := fc.Get(context.Background(), deniedKey, &ban); err != nil {
		t.Fatalf("Get denied BannedIP: %v", err)
	}
	if ban.Spec.Country != "CN" {
		t.Errorf("Spec.Country = %q, want CN", ban.Spec.Country)
	}
	if !strings.Contains(ban.Spec.Reason, "geo instant-ban (CN)") {
		t.Errorf("Spec.Reason = %q, want geo instant-ban (CN)", ban.Spec.Reason)
	}
	// 10m * 4 = 40m, capped by MaxBanDuration = 30m.
	if ban.Spec.ExpiresAt == nil {
		t.Fatal("Spec.ExpiresAt is nil")
	}
	dur := time.Until(ban.Spec.ExpiresAt.Time)
	if dur < 29*time.Minute || dur > 31*time.Minute {
		t.Errorf("ban duration = %s, want ~30m (capped by MaxBanDuration)", dur)
	}

	// Verify allowlisted IP and single-strike US IP were NOT banned.
	for _, untouchedIP := range []string{"10.0.0.9", "198.51.100.10"} {
		k := types.NamespacedName{Name: BannedIPResourceName(policy.Name, untouchedIP), Namespace: "default"}
		var other v1alpha1.BannedIP
		if err := fc.Get(context.Background(), k, &other); err == nil {
			t.Errorf("expected IP %s NOT to be banned, but found BannedIP %s", untouchedIP, other.Name)
		}
	}
}

func TestPodTailerOnMaxBansReachedCallback(t *testing.T) {
	ctx := context.Background()
	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "cap-policy", Namespace: "default"},
		Spec: v1alpha1.BanPolicySpec{
			Detection: v1alpha1.DetectionSpec{Pattern: `failed (?P<ip>\S+)`},
			Threshold: v1alpha1.ThresholdSpec{
				MaxRetry:    1,
				FindTime:    metav1.Duration{Duration: 1 * time.Minute},
				BanDuration: metav1.Duration{Duration: 5 * time.Minute},
			},
			MaxActiveBans: 1,
		},
	}

	fc := newFakeClientWithIndex(t, policy)
	win, err := NewSlidingWindow(1, time.Minute, nil)
	if err != nil {
		t.Fatalf("NewSlidingWindow: %v", err)
	}

	var mu sync.Mutex
	var gotIP string
	var gotActive int
	tailer := &PodTailer{
		Client: fc,
		Policy: policy,
		Window: win,
		OnMaxBansReached: func(ip string, active int) {
			mu.Lock()
			defer mu.Unlock()
			gotIP = ip
			gotActive = active
		},
	}

	now := time.Now()
	if err := tailer.ensureBannedIP(ctx, "203.0.113.1", 1, now); err != nil {
		t.Fatalf("first ban should succeed: %v", err)
	}
	if err := tailer.ensureBannedIP(ctx, "203.0.113.2", 1, now); err == nil {
		t.Fatal("second ban should fail due to maxActiveBans=1")
	}

	mu.Lock()
	defer mu.Unlock()
	if gotIP != "203.0.113.2" || gotActive != 1 {
		t.Errorf("OnMaxBansReached got (%q, %d), want (203.0.113.2, 1)", gotIP, gotActive)
	}
}
