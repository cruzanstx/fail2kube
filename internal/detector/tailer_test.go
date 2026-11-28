package detector

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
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
