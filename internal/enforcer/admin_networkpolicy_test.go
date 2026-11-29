package enforcer

import (
	"context"
	"slices"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
)

func TestAdminNetworkPolicyEnforcer_SyncUpdateAndCleanup(t *testing.T) {
	scheme := newTestScheme(t)
	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "ssh-jail",
			Namespace: "prod",
		},
		Spec: v1alpha1.BanPolicySpec{
			Selector: metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "bastion"},
			},
			Enforcement: v1alpha1.EnforcementSpec{
				Mode: v1alpha1.EnforcementAdminNetworkPolicy,
				TargetPodSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{"role": "edge-ssh"},
					MatchExpressions: []metav1.LabelSelectorRequirement{
						{
							Key:      "tier",
							Operator: metav1.LabelSelectorOpIn,
							Values:   []string{"frontend", "dmz"},
						},
					},
				},
			},
		},
	}

	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(policy).Build()
	enf := &AdminNetworkPolicyEnforcer{Client: c}
	ctx := context.Background()
	key := types.NamespacedName{Name: ManagedAdminNetworkPolicyName(policy)}

	// 1. Initial Sync creates cluster-scoped AdminNetworkPolicy with default priority 50.
	if err := enf.Sync(ctx, policy, []string{"203.0.113.5", "2001:db8::9", "198.51.100.3"}); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}

	got := &unstructured.Unstructured{}
	got.SetGroupVersionKind(adminNetworkPolicyGVK)
	if err := c.Get(ctx, key, got); err != nil {
		t.Fatalf("get AdminNetworkPolicy: %v", err)
	}

	if got.GetNamespace() != "" {
		t.Fatalf("expected cluster-scoped AdminNetworkPolicy (empty namespace), got %q", got.GetNamespace())
	}
	if got.GetLabels()["app.kubernetes.io/managed-by"] != "fail2kube" ||
		got.GetLabels()["fail2kube.io/policy"] != "ssh-jail" ||
		got.GetLabels()["fail2kube.io/namespace"] != "prod" {
		t.Fatalf("unexpected labels: %v", got.GetLabels())
	}

	priority, found, err := unstructured.NestedInt64(got.Object, "spec", "priority")
	if err != nil || !found || priority != int64(v1alpha1.DefaultAdminNetworkPolicyPriority) {
		t.Fatalf("priority = (%d, %v, %v), want %d", priority, found, err, v1alpha1.DefaultAdminNetworkPolicyPriority)
	}

	nsLabel, _, _ := unstructured.NestedString(got.Object, "spec", "subject", "pods", "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name")
	if nsLabel != "prod" {
		t.Fatalf("namespaceSelector metadata.name = %q, want %q", nsLabel, "prod")
	}
	podLabel, _, _ := unstructured.NestedString(got.Object, "spec", "subject", "pods", "podSelector", "matchLabels", "role")
	if podLabel != "edge-ssh" {
		t.Fatalf("podSelector matchLabels.role = %q, want %q", podLabel, "edge-ssh")
	}

	ingressRules, _, _ := unstructured.NestedSlice(got.Object, "spec", "ingress")
	if len(ingressRules) != 1 {
		t.Fatalf("expected 1 ingress rule, got %+v", ingressRules)
	}
	rule := ingressRules[0].(map[string]any)
	if rule["action"] != "Deny" || rule["name"] != adminNetworkPolicyRule {
		t.Fatalf("unexpected ingress rule: %+v", rule)
	}
	fromPeers, _, _ := unstructured.NestedSlice(rule, "from")
	if len(fromPeers) != 1 {
		t.Fatalf("expected 1 from peer, got %+v", fromPeers)
	}
	networks, _, _ := unstructured.NestedStringSlice(fromPeers[0].(map[string]any), "networks")
	wantNetworks := []string{"198.51.100.3/32", "203.0.113.5/32", "2001:db8::9/128"}
	if !slices.Equal(networks, wantNetworks) {
		t.Fatalf("networks = %v, want %v", networks, wantNetworks)
	}

	// 2. Idempotent re-sync skips Update.
	rvBefore := got.GetResourceVersion()
	if err := enf.Sync(ctx, policy, []string{"2001:db8::9/128", "198.51.100.3", "203.0.113.5/32"}); err != nil {
		t.Fatalf("idempotent Sync failed: %v", err)
	}
	if err := c.Get(ctx, key, got); err != nil {
		t.Fatalf("get AdminNetworkPolicy: %v", err)
	}
	if got.GetResourceVersion() != rvBefore {
		t.Fatalf("expected idempotent Sync to skip update (rv %s -> %s)", rvBefore, got.GetResourceVersion())
	}

	// 3. Explicit priority 0 (highest priority) is respected and updates the resource.
	zeroPriority := int32(0)
	policy.Spec.Enforcement.AdminNetworkPolicyPriority = &zeroPriority
	if err := enf.Sync(ctx, policy, []string{"203.0.113.5"}); err != nil {
		t.Fatalf("priority=0 Sync failed: %v", err)
	}
	if err := c.Get(ctx, key, got); err != nil {
		t.Fatalf("get AdminNetworkPolicy after priority update: %v", err)
	}
	priority, _, _ = unstructured.NestedInt64(got.Object, "spec", "priority")
	if priority != 0 {
		t.Fatalf("priority = %d, want 0", priority)
	}

	// 4. Empty Sync auto-deletes the AdminNetworkPolicy.
	if err := enf.Sync(ctx, policy, nil); err != nil {
		t.Fatalf("empty Sync failed: %v", err)
	}
	if err := c.Get(ctx, key, got); !apierrors.IsNotFound(err) {
		t.Fatalf("expected AdminNetworkPolicy NotFound after empty Sync, got err=%v", err)
	}

	// 5. Cleanup when already absent is a no-op.
	if err := enf.Cleanup(ctx, policy); err != nil {
		t.Fatalf("Cleanup when absent should not error: %v", err)
	}
}
