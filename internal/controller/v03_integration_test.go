package controller

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
	"github.com/cruzanstx/fail2kube/internal/enforcer"
)

func TestV03BlocklistSyncAndAllowlistExemption(t *testing.T) {
	ns := createTestNamespace(t, "v03-blocklist")

	feedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"v1"`)
		_, _ = fmt.Fprintln(w, "; Spamhaus-style comment")
		_, _ = fmt.Fprintln(w, "198.51.100.0/24 ; scanner net")
		_, _ = fmt.Fprintln(w, "203.0.113.10 ; allowlisted below")
		_, _ = fmt.Fprintln(w, "203.0.113.20")
	}))
	t.Cleanup(feedServer.Close)

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "local-blocklist",
			Namespace: ns,
		},
		Data: map[string]string{
			"cidrs.txt": "# local air-gapped list\n192.0.2.55\n10.0.0.5\n",
		},
	}
	if err := k8sClient.Create(suiteCtx, cm); err != nil {
		t.Fatalf("create blocklist ConfigMap: %v", err)
	}

	// Blocklist-only policy (no detection pattern/preset/recidive).
	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "blocklist-only",
			Namespace: ns,
		},
		Spec: v1alpha1.BanPolicySpec{
			Selector: metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "web"},
			},
			Blocklists: []v1alpha1.BlocklistSourceSpec{
				{
					Name:            "http-feed",
					URL:             feedServer.URL,
					RefreshInterval: metav1.Duration{Duration: 1 * time.Hour},
					MaxCIDRs:        100,
				},
				{
					Name: "cm-feed",
					ConfigMapRef: &v1alpha1.BlocklistConfigMapRef{
						Name: "local-blocklist",
						Key:  "cidrs.txt",
					},
					RefreshInterval: metav1.Duration{Duration: 1 * time.Hour},
					MaxCIDRs:        100,
				},
			},
			BlocklistMaxCIDRs: 500,
			Allowlist:         []string{"203.0.113.10", "10.0.0.0/8"},
			Threshold: v1alpha1.ThresholdSpec{
				MaxRetry:    5,
				FindTime:    metav1.Duration{Duration: 5 * time.Minute},
				BanDuration: metav1.Duration{Duration: 1 * time.Hour},
			},
			Enforcement: v1alpha1.EnforcementSpec{
				Mode: v1alpha1.EnforcementNetworkPolicy,
			},
		},
	}
	if err := k8sClient.Create(suiteCtx, policy); err != nil {
		t.Fatalf("create blocklist-only BanPolicy: %v", err)
	}

	// Expected effective CIDRs: 192.0.2.55/32, 198.51.100.0/24, 203.0.113.20/32 (3 total).
	// Allowlisted 203.0.113.10/32 and 10.0.0.5/32 must be excluded.
	wantCIDRs := []string{"192.0.2.55/32", "198.51.100.0/24", "203.0.113.20/32"}

	eventually(t, 15*time.Second, 150*time.Millisecond, "blocklist status synced", func() error {
		var got v1alpha1.BanPolicy
		if err := k8sClient.Get(suiteCtx, types.NamespacedName{Name: policy.Name, Namespace: ns}, &got); err != nil {
			return err
		}
		if got.Status.BlocklistCIDRs != 3 {
			return fmt.Errorf("expected blocklistCIDRs=3, got %d", got.Status.BlocklistCIDRs)
		}
		if got.Status.BlocklistSyncedAt == nil || got.Status.BlocklistSyncedAt.IsZero() {
			return fmt.Errorf("expected non-zero blocklistSyncedAt")
		}
		if got.Status.WatchedPods != 0 {
			return fmt.Errorf("expected watchedPods=0 for blocklist-only policy, got %d", got.Status.WatchedPods)
		}
		cond := meta.FindStatusCondition(got.Status.Conditions, "Ready")
		if cond == nil || cond.Status != metav1.ConditionTrue {
			return fmt.Errorf("expected Ready=True, got %+v", cond)
		}
		return nil
	})

	npName := enforcer.ManagedNetworkPolicyName(policy)
	eventually(t, 15*time.Second, 150*time.Millisecond, "NetworkPolicy enforces blocklist CIDRs with allowlist exempted", func() error {
		var np networkingv1.NetworkPolicy
		if err := k8sClient.Get(suiteCtx, types.NamespacedName{Name: npName, Namespace: ns}, &np); err != nil {
			return err
		}
		var excepted []string
		for _, rule := range np.Spec.Ingress {
			for _, peer := range rule.From {
				if peer.IPBlock != nil {
					excepted = append(excepted, peer.IPBlock.Except...)
				}
			}
		}
		slices.Sort(excepted)
		if !slices.Equal(excepted, wantCIDRs) {
			return fmt.Errorf("expected NetworkPolicy ipBlock.except=%v, got %v", wantCIDRs, excepted)
		}
		return nil
	})
}

func TestV03RecentBansHistoryLifecycle(t *testing.T) {
	ns := createTestNamespace(t, "v03-history")

	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "history-policy",
			Namespace: ns,
		},
		Spec: v1alpha1.BanPolicySpec{
			Selector: metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "api"},
			},
			Detection: v1alpha1.DetectionSpec{
				Pattern: `failed login from (?P<ip>\S+)`,
			},
			Threshold: v1alpha1.ThresholdSpec{
				MaxRetry:    3,
				FindTime:    metav1.Duration{Duration: 5 * time.Minute},
				BanDuration: metav1.Duration{Duration: 1 * time.Hour},
			},
			Enforcement: v1alpha1.EnforcementSpec{
				Mode: v1alpha1.EnforcementDryRun,
			},
			MaxBanHistory: 10,
		},
	}
	if err := k8sClient.Create(suiteCtx, policy); err != nil {
		t.Fatalf("create BanPolicy: %v", err)
	}

	eventually(t, 10*time.Second, 100*time.Millisecond, "policy ready", func() error {
		var got v1alpha1.BanPolicy
		if err := k8sClient.Get(suiteCtx, types.NamespacedName{Name: policy.Name, Namespace: ns}, &got); err != nil {
			return err
		}
		cond := meta.FindStatusCondition(got.Status.Conditions, "Ready")
		if cond == nil || cond.Status != metav1.ConditionTrue {
			return fmt.Errorf("policy not ready yet: %+v", cond)
		}
		return nil
	})

	expires := metav1.NewTime(time.Now().Add(30 * time.Minute))
	ban := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "history-ban-1",
			Namespace: ns,
		},
		Spec: v1alpha1.BannedIPSpec{
			IP:           "203.0.113.77/32",
			PolicyName:   policy.Name,
			ExpiresAt:    &expires,
			Reason:       "manual test ban",
			OffenseCount: 2,
			Source:       v1alpha1.BanSourceManual,
			Country:      "US",
		},
	}
	if err := k8sClient.Create(suiteCtx, ban); err != nil {
		t.Fatalf("create BannedIP: %v", err)
	}

	eventually(t, 15*time.Second, 150*time.Millisecond, "status.recentBans populated on ban", func() error {
		var got v1alpha1.BanPolicy
		if err := k8sClient.Get(suiteCtx, types.NamespacedName{Name: policy.Name, Namespace: ns}, &got); err != nil {
			return err
		}
		if len(got.Status.RecentBans) != 1 {
			return fmt.Errorf("expected 1 recentBan entry, got %d", len(got.Status.RecentBans))
		}
		entry := got.Status.RecentBans[0]
		if entry.IP != "203.0.113.77/32" || entry.OffenseCount != 2 || entry.Country != "US" || entry.UnbannedAt != nil {
			return fmt.Errorf("unexpected recentBan entry: %+v", entry)
		}
		return nil
	})

	// Delete the BannedIP and verify unbannedAt is recorded in status.recentBans.
	if err := k8sClient.Delete(suiteCtx, ban); err != nil {
		t.Fatalf("delete BannedIP: %v", err)
	}

	eventually(t, 15*time.Second, 150*time.Millisecond, "status.recentBans updated with unbannedAt on delete", func() error {
		var got v1alpha1.BanPolicy
		if err := k8sClient.Get(suiteCtx, types.NamespacedName{Name: policy.Name, Namespace: ns}, &got); err != nil {
			return err
		}
		if len(got.Status.RecentBans) != 1 {
			return fmt.Errorf("expected 1 recentBan entry after delete, got %d", len(got.Status.RecentBans))
		}
		entry := got.Status.RecentBans[0]
		if entry.UnbannedAt == nil || entry.UnbannedAt.IsZero() {
			return fmt.Errorf("expected non-nil unbannedAt after delete, got %+v", entry)
		}
		return nil
	})
}

func TestV03StateCheckpointHydrationAcrossRestart(t *testing.T) {
	ns := createTestNamespace(t, "v03-checkpoint")

	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "checkpoint-policy",
			Namespace: ns,
		},
		Spec: v1alpha1.BanPolicySpec{
			Selector: metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "ssh"},
			},
			Detection: v1alpha1.DetectionSpec{
				Pattern: `Failed password from (?P<ip>\S+)`,
			},
			Threshold: v1alpha1.ThresholdSpec{
				MaxRetry:    3,
				FindTime:    metav1.Duration{Duration: 5 * time.Minute},
				BanDuration: metav1.Duration{Duration: 10 * time.Minute},
				Increment: &v1alpha1.BanIncrementSpec{
					Enabled:        true,
					Multiplier:     2,
					MaxBanDuration: metav1.Duration{Duration: 1 * time.Hour},
					RecidiveWindow: metav1.Duration{Duration: 24 * time.Hour},
				},
			},
			Enforcement: v1alpha1.EnforcementSpec{
				Mode: v1alpha1.EnforcementDryRun,
			},
			StateCheckpoint: &v1alpha1.StateCheckpointSpec{
				Enabled:    true,
				MaxEntries: 1000,
			},
		},
	}
	if err := k8sClient.Create(suiteCtx, policy); err != nil {
		t.Fatalf("create checkpoint BanPolicy: %v", err)
	}

	cmKey := types.NamespacedName{Namespace: ns, Name: "fail2kube-state-checkpoint-policy"}
	policyKey := types.NamespacedName{Namespace: ns, Name: policy.Name}

	eventually(t, 15*time.Second, 150*time.Millisecond, "stateCheckpoint ConfigMap created with OwnerReference", func() error {
		var cm corev1.ConfigMap
		if err := k8sClient.Get(suiteCtx, cmKey, &cm); err != nil {
			return err
		}
		if len(cm.OwnerReferences) == 0 || cm.OwnerReferences[0].Name != policy.Name {
			return fmt.Errorf("expected OwnerReference pointing to %s, got %+v", policy.Name, cm.OwnerReferences)
		}
		if _, ok := cm.Data["offenses.json"]; !ok {
			return fmt.Errorf("expected offenses.json key in checkpoint ConfigMap")
		}
		return nil
	})

	// Record offense #1 in the active session's SlidingWindow and persist checkpoint.
	testPolicyReconciler.mu.Lock()
	sess1 := testPolicyReconciler.sessions[policyKey]
	testPolicyReconciler.mu.Unlock()
	if sess1 == nil || sess1.window == nil {
		t.Fatalf("expected active session with SlidingWindow for %s", policyKey)
	}

	now := time.Now().UTC()
	var latestPolicy v1alpha1.BanPolicy
	if err := k8sClient.Get(suiteCtx, policyKey, &latestPolicy); err != nil {
		t.Fatalf("get latest policy: %v", err)
	}
	dur1, off1, esc1 := sess1.window.NextBanDuration(
		"198.51.100.42",
		now,
		latestPolicy.Spec.Threshold.BanDuration.Duration,
		latestPolicy.Spec.Threshold.Increment,
	)
	if dur1 != 10*time.Minute || off1 != 1 || esc1 {
		t.Fatalf("offense 1: got (%s, %d, %v), want (10m, 1, false)", dur1, off1, esc1)
	}
	if err := saveStateCheckpoint(suiteCtx, k8sClient, testScheme, &latestPolicy, sess1.window); err != nil {
		t.Fatalf("saveStateCheckpoint: %v", err)
	}

	// Wait for the manager's cached client to observe the updated checkpoint ConfigMap.
	eventually(t, 10*time.Second, 50*time.Millisecond, "manager cache sees persisted offense in checkpoint ConfigMap", func() error {
		var cm corev1.ConfigMap
		if err := testPolicyReconciler.Client.Get(suiteCtx, cmKey, &cm); err != nil {
			return err
		}
		if !strings.Contains(cm.Data["offenses.json"], "198.51.100.42/32") {
			return fmt.Errorf("checkpoint ConfigMap does not yet contain 198.51.100.42/32: %s", cm.Data["offenses.json"])
		}
		return nil
	})

	// Simulate controller restart by dropping in-memory session and re-creating via ensureSession.
	testPolicyReconciler.stopSession(policyKey)
	sess2, err := testPolicyReconciler.ensureSession(suiteCtx, policyKey, &latestPolicy)
	if err != nil {
		t.Fatalf("ensureSession after restart: %v", err)
	}
	if sess2 == nil || sess2.window == nil {
		t.Fatalf("expected hydrated session after restart")
	}

	// Offense #2 after restart must escalate to 20m (offenseCount=2).
	dur2, off2, esc2 := sess2.window.NextBanDuration(
		"198.51.100.42",
		now.Add(5*time.Minute),
		latestPolicy.Spec.Threshold.BanDuration.Duration,
		latestPolicy.Spec.Threshold.Increment,
	)
	if dur2 != 20*time.Minute || off2 != 2 || !esc2 {
		t.Fatalf("offense 2 after restart: got (%s, %d, %v), want (20m, 2, true)", dur2, off2, esc2)
	}
}
