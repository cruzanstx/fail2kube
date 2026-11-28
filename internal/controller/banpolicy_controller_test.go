package controller

import (
	"fmt"
	"slices"
	"testing"
	"time"

	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
)

func TestBanPolicy_StatusReadyAndActiveBans(t *testing.T) {
	ns := createTestNamespace(t, "bp-status")
	policy := newBaseBanPolicy(ns, "status-policy", v1alpha1.EnforcementNetworkPolicy)
	if err := k8sClient.Create(suiteCtx, policy); err != nil {
		t.Fatalf("create BanPolicy: %v", err)
	}

	policyKey := types.NamespacedName{Name: policy.Name, Namespace: ns}

	eventually(t, 15*time.Second, 150*time.Millisecond, "BanPolicy Ready=True and ActiveBans=0", func() error {
		var p v1alpha1.BanPolicy
		if err := k8sClient.Get(suiteCtx, policyKey, &p); err != nil {
			return err
		}
		if p.Status.ObservedGeneration != p.Generation {
			return fmt.Errorf("observedGeneration=%d != generation=%d", p.Status.ObservedGeneration, p.Generation)
		}
		cond := meta.FindStatusCondition(p.Status.Conditions, "Ready")
		if cond == nil || cond.Status != metav1.ConditionTrue {
			return fmt.Errorf("expected Ready=True, got %+v", cond)
		}
		if p.Status.ActiveBans != 0 {
			return fmt.Errorf("expected ActiveBans=0, got %d", p.Status.ActiveBans)
		}
		return nil
	})

	expires := metav1.NewTime(time.Now().Add(5 * time.Minute))
	ban1 := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "status-ban-1", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "198.51.100.1",
			PolicyName: policy.Name,
			ExpiresAt:  &expires,
		},
	}
	ban2 := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "status-ban-2", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "198.51.100.2",
			PolicyName: policy.Name,
			ExpiresAt:  &expires,
		},
	}
	if err := k8sClient.Create(suiteCtx, ban1); err != nil {
		t.Fatalf("create ban1: %v", err)
	}
	if err := k8sClient.Create(suiteCtx, ban2); err != nil {
		t.Fatalf("create ban2: %v", err)
	}

	eventually(t, 15*time.Second, 150*time.Millisecond, "BanPolicy ActiveBans=2", func() error {
		var p v1alpha1.BanPolicy
		if err := k8sClient.Get(suiteCtx, policyKey, &p); err != nil {
			return err
		}
		if p.Status.ActiveBans != 2 {
			return fmt.Errorf("expected ActiveBans=2, got %d", p.Status.ActiveBans)
		}
		return nil
	})

	if err := k8sClient.Delete(suiteCtx, ban1); err != nil {
		t.Fatalf("delete ban1: %v", err)
	}

	eventually(t, 15*time.Second, 150*time.Millisecond, "BanPolicy ActiveBans=1 after deletion", func() error {
		var p v1alpha1.BanPolicy
		if err := k8sClient.Get(suiteCtx, policyKey, &p); err != nil {
			return err
		}
		if p.Status.ActiveBans != 1 {
			return fmt.Errorf("expected ActiveBans=1, got %d", p.Status.ActiveBans)
		}
		return nil
	})
}

func TestBanPolicy_InvalidRegexMarksNotReady(t *testing.T) {
	ns := createTestNamespace(t, "bp-invalid")
	policy := newBaseBanPolicy(ns, "invalid-regex-policy", v1alpha1.EnforcementDryRun)
	policy.Spec.Detection.Pattern = "[unclosed-regex"
	if err := k8sClient.Create(suiteCtx, policy); err != nil {
		t.Fatalf("create BanPolicy with invalid regex: %v", err)
	}

	policyKey := types.NamespacedName{Name: policy.Name, Namespace: ns}

	eventually(t, 15*time.Second, 150*time.Millisecond, "BanPolicy Ready=False on invalid regex", func() error {
		var p v1alpha1.BanPolicy
		if err := k8sClient.Get(suiteCtx, policyKey, &p); err != nil {
			return err
		}
		cond := meta.FindStatusCondition(p.Status.Conditions, "Ready")
		if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "InvalidDetectionConfig" {
			return fmt.Errorf("expected Ready=False Reason=InvalidDetectionConfig, got %+v", cond)
		}
		return nil
	})

	// Fix the regex and verify Ready recovers to True.
	var latest v1alpha1.BanPolicy
	if err := k8sClient.Get(suiteCtx, policyKey, &latest); err != nil {
		t.Fatalf("get BanPolicy: %v", err)
	}
	latest.Spec.Detection.Pattern = `failed login from (?P<ip>\S+)`
	if err := k8sClient.Update(suiteCtx, &latest); err != nil {
		t.Fatalf("update BanPolicy regex: %v", err)
	}

	eventually(t, 15*time.Second, 150*time.Millisecond, "BanPolicy Ready=True after fixing regex", func() error {
		var p v1alpha1.BanPolicy
		if err := k8sClient.Get(suiteCtx, policyKey, &p); err != nil {
			return err
		}
		if p.Status.ObservedGeneration != p.Generation {
			return fmt.Errorf("observedGeneration=%d != generation=%d", p.Status.ObservedGeneration, p.Generation)
		}
		cond := meta.FindStatusCondition(p.Status.Conditions, "Ready")
		if cond == nil || cond.Status != metav1.ConditionTrue {
			return fmt.Errorf("expected Ready=True, got %+v", cond)
		}
		return nil
	})
}

func TestBanPolicy_NetworkPolicyConflictDetection(t *testing.T) {
	ns := createTestNamespace(t, "bp-conflict")
	policy := newBaseBanPolicy(ns, "web-policy", v1alpha1.EnforcementNetworkPolicy)
	policy.Spec.Selector = metav1.LabelSelector{
		MatchLabels: map[string]string{"app": "web"},
	}
	if err := k8sClient.Create(suiteCtx, policy); err != nil {
		t.Fatalf("create BanPolicy: %v", err)
	}

	policyKey := types.NamespacedName{Name: policy.Name, Namespace: ns}

	// Initially no conflicts.
	eventually(t, 15*time.Second, 150*time.Millisecond, "initial NetworkPolicyConflict=False", func() error {
		var p v1alpha1.BanPolicy
		if err := k8sClient.Get(suiteCtx, policyKey, &p); err != nil {
			return err
		}
		cond := meta.FindStatusCondition(p.Status.Conditions, "NetworkPolicyConflict")
		if cond == nil || cond.Status != metav1.ConditionFalse {
			return fmt.Errorf("expected NetworkPolicyConflict=False, got %+v", cond)
		}
		if len(p.Status.ConflictingPolicies) != 0 {
			return fmt.Errorf("expected no conflicting policies, got %v", p.Status.ConflictingPolicies)
		}
		return nil
	})

	// Create a non-conflicting NetworkPolicy targeting a different app.
	nonConflictNP := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-other-app", Namespace: ns},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "other"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{{}},
		},
	}
	if err := k8sClient.Create(suiteCtx, nonConflictNP); err != nil {
		t.Fatalf("create non-conflicting NetworkPolicy: %v", err)
	}

	// Create a conflicting allow-all NetworkPolicy targeting the same pods.
	conflictNP1 := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-all-web", Namespace: ns},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{{}},
		},
	}
	if err := k8sClient.Create(suiteCtx, conflictNP1); err != nil {
		t.Fatalf("create conflicting NetworkPolicy 1: %v", err)
	}

	eventually(t, 15*time.Second, 150*time.Millisecond, "conflict detected for allow-all-web", func() error {
		var p v1alpha1.BanPolicy
		if err := k8sClient.Get(suiteCtx, policyKey, &p); err != nil {
			return err
		}
		cond := meta.FindStatusCondition(p.Status.Conditions, "NetworkPolicyConflict")
		if cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != "ConflictingNetworkPolicies" {
			return fmt.Errorf("expected NetworkPolicyConflict=True, got %+v", cond)
		}
		if !slices.Equal(p.Status.ConflictingPolicies, []string{"allow-all-web"}) {
			return fmt.Errorf("expected ConflictingPolicies=[allow-all-web], got %v", p.Status.ConflictingPolicies)
		}
		return nil
	})

	// Create a second conflicting namespace-wide allow 0.0.0.0/0 NetworkPolicy.
	conflictNP2 := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-all-cidr", Namespace: ns},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{
					From: []networkingv1.NetworkPolicyPeer{
						{IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0"}},
					},
				},
			},
		},
	}
	if err := k8sClient.Create(suiteCtx, conflictNP2); err != nil {
		t.Fatalf("create conflicting NetworkPolicy 2: %v", err)
	}

	eventually(t, 15*time.Second, 150*time.Millisecond, "both conflicting NetworkPolicies reported sorted", func() error {
		var p v1alpha1.BanPolicy
		if err := k8sClient.Get(suiteCtx, policyKey, &p); err != nil {
			return err
		}
		want := []string{"allow-all-cidr", "allow-all-web"}
		if !slices.Equal(p.Status.ConflictingPolicies, want) {
			return fmt.Errorf("expected ConflictingPolicies=%v, got %v", want, p.Status.ConflictingPolicies)
		}
		return nil
	})

	// Delete both conflicting policies and verify conflict clears.
	if err := k8sClient.Delete(suiteCtx, conflictNP1); err != nil {
		t.Fatalf("delete conflictNP1: %v", err)
	}
	if err := k8sClient.Delete(suiteCtx, conflictNP2); err != nil {
		t.Fatalf("delete conflictNP2: %v", err)
	}

	eventually(t, 15*time.Second, 150*time.Millisecond, "NetworkPolicyConflict clears after deletion", func() error {
		var p v1alpha1.BanPolicy
		if err := k8sClient.Get(suiteCtx, policyKey, &p); err != nil {
			return err
		}
		cond := meta.FindStatusCondition(p.Status.Conditions, "NetworkPolicyConflict")
		if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "NoConflicts" {
			return fmt.Errorf("expected NetworkPolicyConflict=False Reason=NoConflicts, got %+v", cond)
		}
		if len(p.Status.ConflictingPolicies) != 0 {
			return fmt.Errorf("expected empty ConflictingPolicies, got %v", p.Status.ConflictingPolicies)
		}
		return nil
	})
}
