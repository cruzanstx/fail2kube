package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
	"github.com/cruzanstx/fail2kube/internal/detector"
	"github.com/cruzanstx/fail2kube/internal/notifier"
)

func TestV02_CrossJailRecidiveTriggerAndNoSelfLoop(t *testing.T) {
	ns := createTestNamespace(t, "v02-recidive")

	// Create two source policies.
	src1 := newBaseBanPolicy(ns, "ssh-jail", v1alpha1.EnforcementDryRun)
	src2 := newBaseBanPolicy(ns, "web-jail", v1alpha1.EnforcementDryRun)
	if err := k8sClient.Create(suiteCtx, src1); err != nil {
		t.Fatalf("create src1: %v", err)
	}
	if err := k8sClient.Create(suiteCtx, src2); err != nil {
		t.Fatalf("create src2: %v", err)
	}

	// Create cross-jail recidive policy (no pattern/patterns/preset required!).
	ignoreManual := true
	recidivePolicy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "recidive-jail",
			Namespace: ns,
		},
		Spec: v1alpha1.BanPolicySpec{
			Selector: metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "edge"},
			},
			Detection: v1alpha1.DetectionSpec{
				Recidive: &v1alpha1.RecidiveSpec{
					Enabled:          true,
					SourcePolicies:   []string{"ssh-jail", "web-jail"},
					IgnoreManualBans: &ignoreManual,
				},
			},
			Threshold: v1alpha1.ThresholdSpec{
				MaxRetry:    2,
				FindTime:    metav1.Duration{Duration: 10 * time.Minute},
				BanDuration: metav1.Duration{Duration: 1 * time.Hour},
			},
			Enforcement: v1alpha1.EnforcementSpec{
				Mode: v1alpha1.EnforcementDryRun,
			},
			MaxActiveBans: 50,
		},
	}
	if err := k8sClient.Create(suiteCtx, recidivePolicy); err != nil {
		t.Fatalf("create recidive BanPolicy: %v", err)
	}

	recidiveKey := types.NamespacedName{Name: recidivePolicy.Name, Namespace: ns}
	eventually(t, 15*time.Second, 150*time.Millisecond, "recidive policy Ready=True with WatchedPods=0", func() error {
		var p v1alpha1.BanPolicy
		if err := k8sClient.Get(suiteCtx, recidiveKey, &p); err != nil {
			return err
		}
		cond := meta.FindStatusCondition(p.Status.Conditions, "Ready")
		if cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != "RecidiveWatching" {
			return fmt.Errorf("expected Ready=True Reason=RecidiveWatching, got %+v", cond)
		}
		if p.Status.WatchedPods != 0 {
			return fmt.Errorf("expected WatchedPods=0, got %d", p.Status.WatchedPods)
		}
		return nil
	})

	expires := metav1.NewTime(time.Now().Add(5 * time.Minute))

	// A manual ban should be ignored because ignoreManualBans=true.
	manualBan := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "manual-ban-1", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "198.51.100.99",
			PolicyName: "ssh-jail",
			Source:     v1alpha1.BanSourceManual,
			ExpiresAt:  &expires,
		},
	}
	if err := k8sClient.Create(suiteCtx, manualBan); err != nil {
		t.Fatalf("create manualBan: %v", err)
	}

	// Detected ban #1 from ssh-jail.
	ban1 := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "detected-ssh-1", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "198.51.100.99",
			PolicyName: "ssh-jail",
			Source:     v1alpha1.BanSourceDetected,
			ExpiresAt:  &expires,
		},
	}
	if err := k8sClient.Create(suiteCtx, ban1); err != nil {
		t.Fatalf("create ban1: %v", err)
	}

	expectedRecidiveBanName := detector.BannedIPResourceName(recidivePolicy.Name, "198.51.100.99/32")
	expectedRecidiveBanKey := types.NamespacedName{Name: expectedRecidiveBanName, Namespace: ns}

	// Only 1 detected ban so far (manual ban ignored) -> recidive ban must NOT exist yet.
	consistently(t, 1*time.Second, 150*time.Millisecond, "recidive ban not created after 1 detected + 1 manual ban", func() error {
		var b v1alpha1.BannedIP
		if err := k8sClient.Get(suiteCtx, expectedRecidiveBanKey, &b); err == nil {
			return fmt.Errorf("unexpected recidive BannedIP created prematurely: %+v", b.Spec)
		}
		return nil
	})

	// Detected ban #2 from web-jail -> should trigger cross-jail recidive ban!
	ban2 := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "detected-web-1", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "198.51.100.99",
			PolicyName: "web-jail",
			Source:     v1alpha1.BanSourceDetected,
			ExpiresAt:  &expires,
		},
	}
	if err := k8sClient.Create(suiteCtx, ban2); err != nil {
		t.Fatalf("create ban2: %v", err)
	}

	eventually(t, 15*time.Second, 150*time.Millisecond, "recidive BannedIP created", func() error {
		var b v1alpha1.BannedIP
		if err := k8sClient.Get(suiteCtx, expectedRecidiveBanKey, &b); err != nil {
			return err
		}
		if b.Spec.Source != v1alpha1.BanSourceRecidive {
			return fmt.Errorf("expected source=%q, got %q", v1alpha1.BanSourceRecidive, b.Spec.Source)
		}
		if b.Spec.PolicyName != recidivePolicy.Name {
			return fmt.Errorf("expected policyName=%q, got %q", recidivePolicy.Name, b.Spec.PolicyName)
		}
		if b.Spec.ExpiresAt == nil {
			return fmt.Errorf("expected non-nil ExpiresAt")
		}
		return nil
	})

	// Verify no self-looping: OffenseCount must remain 1 and ActiveBans on recidive-jail must remain 1.
	consistently(t, 1500*time.Millisecond, 200*time.Millisecond, "recidive policy does not self-loop", func() error {
		var list v1alpha1.BannedIPList
		if err := k8sClient.List(suiteCtx, &list, client.InNamespace(ns)); err != nil {
			return err
		}
		recidiveBans := 0
		for _, item := range list.Items {
			if item.Spec.PolicyName == recidivePolicy.Name {
				recidiveBans++
				if item.Spec.OffenseCount != 1 {
					return fmt.Errorf("recidive ban self-looped: OffenseCount=%d", item.Spec.OffenseCount)
				}
			}
		}
		if recidiveBans != 1 {
			return fmt.Errorf("expected exactly 1 recidive BannedIP, got %d", recidiveBans)
		}
		return nil
	})
}

func TestV02_WebhookNotificationsOnBanAndUnbanWithSecretRef(t *testing.T) {
	ns := createTestNamespace(t, "v02-notify")

	var mu sync.Mutex
	var received []notifier.Event
	var authHeaders []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev notifier.Event
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, ev)
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Store webhook URL + bearer token in a Kubernetes Secret.
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "webhook-creds",
			Namespace: ns,
		},
		StringData: map[string]string{
			"url":   srv.URL,
			"token": "super-secret-token",
		},
	}
	if err := k8sClient.Create(suiteCtx, secret); err != nil {
		t.Fatalf("create Secret: %v", err)
	}

	policy := newBaseBanPolicy(ns, "notify-policy", v1alpha1.EnforcementDryRun)
	policy.Spec.Notifications = []v1alpha1.NotificationSpec{
		{
			Name:     "test-generic",
			Provider: string(notifier.ProviderGeneric),
			SecretRef: &v1alpha1.NotificationSecretRef{
				Name:     "webhook-creds",
				URLKey:   "url",
				TokenKey: "token",
			},
			Events: []string{string(notifier.EventBan), string(notifier.EventUnban)},
		},
	}
	if err := k8sClient.Create(suiteCtx, policy); err != nil {
		t.Fatalf("create BanPolicy: %v", err)
	}

	expires := metav1.NewTime(time.Now().Add(5 * time.Minute))
	ban := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "notify-ban-1", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "203.0.113.55",
			PolicyName: policy.Name,
			Source:     v1alpha1.BanSourceDetected,
			Country:    "DE",
			Reason:     "5 failed logins",
			ExpiresAt:  &expires,
		},
	}
	if err := k8sClient.Create(suiteCtx, ban); err != nil {
		t.Fatalf("create BannedIP: %v", err)
	}

	eventually(t, 15*time.Second, 150*time.Millisecond, "ban webhook received", func() error {
		mu.Lock()
		defer mu.Unlock()
		for i, ev := range received {
			if ev.Type == notifier.EventBan && ev.IP == "203.0.113.55" {
				if ev.Country != "DE" {
					return fmt.Errorf("expected country=DE, got %q", ev.Country)
				}
				if authHeaders[i] != "Bearer super-secret-token" {
					return fmt.Errorf("expected Bearer auth header, got %q", authHeaders[i])
				}
				return nil
			}
		}
		return fmt.Errorf("ban event not received yet (got %d events)", len(received))
	})

	// Delete the BannedIP and verify EventUnban is delivered.
	if err := k8sClient.Delete(suiteCtx, ban); err != nil {
		t.Fatalf("delete BannedIP: %v", err)
	}

	eventually(t, 15*time.Second, 150*time.Millisecond, "unban webhook received", func() error {
		mu.Lock()
		defer mu.Unlock()
		for _, ev := range received {
			if ev.Type == notifier.EventUnban && ev.IP == "203.0.113.55" {
				return nil
			}
		}
		return fmt.Errorf("unban event not received yet (got %d events)", len(received))
	})
}

func TestV02_CRDValidationGeoAndNewPresets(t *testing.T) {
	ns := createTestNamespace(t, "v02-crd")

	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "geo-traefik-policy",
			Namespace: ns,
		},
		Spec: v1alpha1.BanPolicySpec{
			Selector: metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "traefik"},
			},
			Detection: v1alpha1.DetectionSpec{
				Preset: "traefik-auth",
				Geo: &v1alpha1.GeoSpec{
					CountryField:          "request_Cf-Ipcountry",
					DenyCountries:         []string{"CN", "RU"},
					InstantBan:            true,
					BanDurationMultiplier: 3,
				},
			},
			Threshold: v1alpha1.ThresholdSpec{
				MaxRetry:    5,
				FindTime:    metav1.Duration{Duration: 5 * time.Minute},
				BanDuration: metav1.Duration{Duration: 1 * time.Hour},
			},
			Enforcement: v1alpha1.EnforcementSpec{
				Mode: v1alpha1.EnforcementDryRun,
			},
		},
	}
	if err := k8sClient.Create(suiteCtx, policy); err != nil {
		t.Fatalf("expected GeoSpec + traefik-auth preset BanPolicy to pass CRD validation, got error: %v", err)
	}

	policyKey := types.NamespacedName{Name: policy.Name, Namespace: ns}
	eventually(t, 15*time.Second, 150*time.Millisecond, "GeoSpec BanPolicy becomes Ready=True", func() error {
		var p v1alpha1.BanPolicy
		if err := k8sClient.Get(suiteCtx, policyKey, &p); err != nil {
			return err
		}
		cond := meta.FindStatusCondition(p.Status.Conditions, "Ready")
		if cond == nil || cond.Status != metav1.ConditionTrue {
			return fmt.Errorf("expected Ready=True, got %+v", cond)
		}
		return nil
	})
}
