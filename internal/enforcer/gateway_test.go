package enforcer

import (
	"context"
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
)

func TestGatewayEnforcer_EnvoySecurityPolicy(t *testing.T) {
	scheme := newTestScheme(t)

	spGVK := schema.GroupVersionKind{
		Group:   "gateway.envoyproxy.io",
		Version: "v1alpha1",
		Kind:    "SecurityPolicy",
	}

	sp := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "gateway.envoyproxy.io/v1alpha1",
			"kind":       "SecurityPolicy",
			"metadata": map[string]any{
				"name":      "web-sec-policy",
				"namespace": "default",
			},
			"spec": map[string]any{
				"authorization": map[string]any{
					"rules": []any{
						map[string]any{
							"name":   "allow-internal",
							"action": "Allow",
							"principal": map[string]any{
								"clientCIDRs": []any{"10.0.0.0/8"},
							},
						},
					},
				},
			},
		},
	}

	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "web-gw-jail",
			Namespace: "default",
		},
		Spec: v1alpha1.BanPolicySpec{
			Enforcement: v1alpha1.EnforcementSpec{
				Mode: v1alpha1.EnforcementGatewayPolicy,
				TargetRef: &v1alpha1.ObjectRef{
					APIVersion: "gateway.envoyproxy.io/v1alpha1",
					Kind:       "SecurityPolicy",
					Name:       "web-sec-policy",
				},
			},
		},
	}

	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, policy).Build()
	enf := &GatewayEnforcer{Client: c}
	ctx := context.Background()
	key := types.NamespacedName{Name: "web-sec-policy", Namespace: "default"}

	// 1. Sync unsorted dual-stack IPs + duplicates.
	if err := enf.Sync(ctx, policy, []string{"203.0.113.10", "2001:db8::2", "198.51.100.5", "203.0.113.10"}); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}

	got := &unstructured.Unstructured{}
	got.SetGroupVersionKind(spGVK)
	if err := c.Get(ctx, key, got); err != nil {
		t.Fatalf("get SecurityPolicy: %v", err)
	}

	defaultAction, _, _ := unstructured.NestedString(got.Object, "spec", "authorization", "defaultAction")
	if defaultAction != "Allow" {
		t.Fatalf("defaultAction = %q, want %q", defaultAction, "Allow")
	}

	rules, found, err := unstructured.NestedSlice(got.Object, "spec", "authorization", "rules")
	if err != nil || !found || len(rules) != 2 {
		t.Fatalf("expected 2 rules (managed + user), got found=%v err=%v rules=%+v", found, err, rules)
	}

	// Managed deny rule is prepended before user rules.
	managedRule := rules[0].(map[string]any)
	if managedRule["name"] != ManagedGatewayRuleName(policy) || managedRule["action"] != "Deny" {
		t.Fatalf("unexpected managed rule: %+v", managedRule)
	}
	gotCIDRs, _, _ := unstructured.NestedStringSlice(managedRule, "principal", "clientCIDRs")
	wantCIDRs := []string{"198.51.100.5/32", "203.0.113.10/32", "2001:db8::2/128"}
	if !slices.Equal(gotCIDRs, wantCIDRs) {
		t.Fatalf("clientCIDRs = %v, want %v", gotCIDRs, wantCIDRs)
	}

	// User rule preserved.
	userRule := rules[1].(map[string]any)
	if userRule["name"] != "allow-internal" {
		t.Fatalf("user rule clobbered: %+v", userRule)
	}

	// 2. Idempotent re-sync does not change ResourceVersion.
	rvBefore := got.GetResourceVersion()
	if err := enf.Sync(ctx, policy, []string{"198.51.100.5/32", "2001:db8::2/128", "203.0.113.10"}); err != nil {
		t.Fatalf("idempotent Sync failed: %v", err)
	}
	if err := c.Get(ctx, key, got); err != nil {
		t.Fatalf("get SecurityPolicy after idempotent sync: %v", err)
	}
	if got.GetResourceVersion() != rvBefore {
		t.Fatalf("expected idempotent sync to skip patch (rv %s -> %s)", rvBefore, got.GetResourceVersion())
	}

	// 3. Update with fewer CIDRs replaces rule in place.
	if err := enf.Sync(ctx, policy, []string{"203.0.113.10"}); err != nil {
		t.Fatalf("update Sync failed: %v", err)
	}
	if err := c.Get(ctx, key, got); err != nil {
		t.Fatalf("get SecurityPolicy after update: %v", err)
	}
	rules, _, _ = unstructured.NestedSlice(got.Object, "spec", "authorization", "rules")
	if len(rules) != 2 {
		t.Fatalf("expected 2 rules after update, got %d", len(rules))
	}
	gotCIDRs, _, _ = unstructured.NestedStringSlice(rules[0].(map[string]any), "principal", "clientCIDRs")
	if !slices.Equal(gotCIDRs, []string{"203.0.113.10/32"}) {
		t.Fatalf("updated clientCIDRs = %v, want [203.0.113.10/32]", gotCIDRs)
	}

	// 4. Empty sync removes only managed rule and preserves user rule.
	if err := enf.Sync(ctx, policy, nil); err != nil {
		t.Fatalf("empty Sync failed: %v", err)
	}
	if err := c.Get(ctx, key, got); err != nil {
		t.Fatalf("get SecurityPolicy after empty sync: %v", err)
	}
	rules, _, _ = unstructured.NestedSlice(got.Object, "spec", "authorization", "rules")
	if len(rules) != 1 || rules[0].(map[string]any)["name"] != "allow-internal" {
		t.Fatalf("expected only user rule after cleanup, got %+v", rules)
	}

	// 5. Repeated Cleanup is a no-op.
	if err := enf.Cleanup(ctx, policy); err != nil {
		t.Fatalf("repeated Cleanup failed: %v", err)
	}
}

func TestGatewayEnforcer_CiliumNetworkPolicy(t *testing.T) {
	scheme := newTestScheme(t)

	cnpGVK := schema.GroupVersionKind{
		Group:   "cilium.io",
		Version: "v2",
		Kind:    "CiliumNetworkPolicy",
	}

	cnp := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "cilium.io/v2",
			"kind":       "CiliumNetworkPolicy",
			"metadata": map[string]any{
				"name":      "app-cilium-policy",
				"namespace": "default",
				"annotations": map[string]any{
					"user.io/keep": "yes",
				},
			},
			"spec": map[string]any{
				"endpointSelector": map[string]any{
					"matchLabels": map[string]any{"app": "web"},
				},
				"ingressDeny": []any{
					map[string]any{
						"fromCIDR": []any{"192.0.2.0/24"},
					},
				},
			},
		},
	}

	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "cilium-jail",
			Namespace: "default",
		},
		Spec: v1alpha1.BanPolicySpec{
			Enforcement: v1alpha1.EnforcementSpec{
				Mode: v1alpha1.EnforcementGatewayPolicy,
				TargetRef: &v1alpha1.ObjectRef{
					APIVersion: "cilium.io/v2",
					Kind:       "CiliumNetworkPolicy",
					Name:       "app-cilium-policy",
				},
			},
		},
	}

	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cnp, policy).Build()
	enf := &GatewayEnforcer{Client: c}
	ctx := context.Background()
	key := types.NamespacedName{Name: "app-cilium-policy", Namespace: "default"}

	// 1. Sync adds managed ingressDeny rule without clobbering user ingressDeny rule.
	if err := enf.Sync(ctx, policy, []string{"203.0.113.5", "2001:db8::9"}); err != nil {
		t.Fatalf("Cilium Sync failed: %v", err)
	}

	got := &unstructured.Unstructured{}
	got.SetGroupVersionKind(cnpGVK)
	if err := c.Get(ctx, key, got); err != nil {
		t.Fatalf("get CiliumNetworkPolicy: %v", err)
	}

	denyRules, _, _ := unstructured.NestedSlice(got.Object, "spec", "ingressDeny")
	if len(denyRules) != 2 {
		t.Fatalf("expected 2 ingressDeny rules, got %+v", denyRules)
	}
	userCIDRs, _, _ := unstructured.NestedStringSlice(denyRules[0].(map[string]any), "fromCIDR")
	if !slices.Equal(userCIDRs, []string{"192.0.2.0/24"}) {
		t.Fatalf("user ingressDeny clobbered: %v", userCIDRs)
	}
	managedCIDRs, _, _ := unstructured.NestedStringSlice(denyRules[1].(map[string]any), "fromCIDR")
	wantCIDRs := []string{"203.0.113.5/32", "2001:db8::9/128"}
	if !slices.Equal(managedCIDRs, wantCIDRs) {
		t.Fatalf("managed fromCIDR = %v, want %v", managedCIDRs, wantCIDRs)
	}

	// 2. Idempotent re-sync skips patch.
	rvBefore := got.GetResourceVersion()
	if err := enf.Sync(ctx, policy, []string{"2001:db8::9", "203.0.113.5/32"}); err != nil {
		t.Fatalf("idempotent Cilium Sync failed: %v", err)
	}
	if err := c.Get(ctx, key, got); err != nil {
		t.Fatalf("get CiliumNetworkPolicy: %v", err)
	}
	if got.GetResourceVersion() != rvBefore {
		t.Fatalf("expected idempotent Cilium sync to skip patch (rv %s -> %s)", rvBefore, got.GetResourceVersion())
	}

	// 3. Update replaces managed rule without duplicating or losing user rule.
	if err := enf.Sync(ctx, policy, []string{"198.51.100.7"}); err != nil {
		t.Fatalf("update Cilium Sync failed: %v", err)
	}
	if err := c.Get(ctx, key, got); err != nil {
		t.Fatalf("get CiliumNetworkPolicy after update: %v", err)
	}
	denyRules, _, _ = unstructured.NestedSlice(got.Object, "spec", "ingressDeny")
	if len(denyRules) != 2 {
		t.Fatalf("expected 2 ingressDeny rules after update, got %+v", denyRules)
	}
	managedCIDRs, _, _ = unstructured.NestedStringSlice(denyRules[1].(map[string]any), "fromCIDR")
	if !slices.Equal(managedCIDRs, []string{"198.51.100.7/32"}) {
		t.Fatalf("updated fromCIDR = %v, want [198.51.100.7/32]", managedCIDRs)
	}

	// 4. Cleanup removes managed rule and annotation, keeping user rule and annotation.
	if err := enf.Cleanup(ctx, policy); err != nil {
		t.Fatalf("Cilium Cleanup failed: %v", err)
	}
	if err := c.Get(ctx, key, got); err != nil {
		t.Fatalf("get CiliumNetworkPolicy after cleanup: %v", err)
	}
	denyRules, _, _ = unstructured.NestedSlice(got.Object, "spec", "ingressDeny")
	if len(denyRules) != 1 {
		t.Fatalf("expected only user ingressDeny rule after cleanup, got %+v", denyRules)
	}
	if got.GetAnnotations()["user.io/keep"] != "yes" {
		t.Fatalf("user annotation lost: %v", got.GetAnnotations())
	}
	if _, exists := got.GetAnnotations()[ciliumAnnotationKey(policy)]; exists {
		t.Fatalf("managed annotation not cleaned up: %v", got.GetAnnotations())
	}
}

func TestGatewayEnforcer_CiliumClusterwideNetworkPolicy(t *testing.T) {
	scheme := newTestScheme(t)

	ccnpGVK := schema.GroupVersionKind{
		Group:   "cilium.io",
		Version: "v2",
		Kind:    "CiliumClusterwideNetworkPolicy",
	}

	ccnp := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "cilium.io/v2",
			"kind":       "CiliumClusterwideNetworkPolicy",
			"metadata": map[string]any{
				"name": "edge-cluster-deny",
			},
			"spec": map[string]any{
				"nodeSelector": map[string]any{
					"matchLabels": map[string]any{"role": "edge"},
				},
			},
		},
	}

	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "edge-jail",
			Namespace: "security",
		},
		Spec: v1alpha1.BanPolicySpec{
			Enforcement: v1alpha1.EnforcementSpec{
				Mode: v1alpha1.EnforcementGatewayPolicy,
				TargetRef: &v1alpha1.ObjectRef{
					Kind: "CiliumClusterwideNetworkPolicy",
					Name: "edge-cluster-deny",
				},
			},
		},
	}

	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(ccnp, policy).Build()
	enf := &GatewayEnforcer{Client: c}
	ctx := context.Background()
	key := types.NamespacedName{Name: "edge-cluster-deny"}

	if err := enf.Sync(ctx, policy, []string{"198.51.100.42"}); err != nil {
		t.Fatalf("CCNP Sync failed: %v", err)
	}

	got := &unstructured.Unstructured{}
	got.SetGroupVersionKind(ccnpGVK)
	if err := c.Get(ctx, key, got); err != nil {
		t.Fatalf("get CCNP: %v", err)
	}
	denyRules, _, _ := unstructured.NestedSlice(got.Object, "spec", "ingressDeny")
	if len(denyRules) != 1 {
		t.Fatalf("expected 1 ingressDeny rule, got %+v", denyRules)
	}

	// Sync with 0 bans removes ingressDeny cleanly.
	if err := enf.Sync(ctx, policy, nil); err != nil {
		t.Fatalf("CCNP empty Sync failed: %v", err)
	}
	if err := c.Get(ctx, key, got); err != nil {
		t.Fatalf("get CCNP after cleanup: %v", err)
	}
	if _, found, _ := unstructured.NestedSlice(got.Object, "spec", "ingressDeny"); found {
		t.Fatalf("expected ingressDeny removed when empty, got %+v", got.Object["spec"])
	}
}

func TestGatewayEnforcer_ValidationAndNonGatewayCleanup(t *testing.T) {
	scheme := newTestScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).Build()
	enf := &GatewayEnforcer{Client: c}
	ctx := context.Background()

	// Unsupported kind errors on Sync, but is a no-op on Cleanup (mode-switch safety).
	ingressPolicy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "ing-jail", Namespace: "default"},
		Spec: v1alpha1.BanPolicySpec{
			Enforcement: v1alpha1.EnforcementSpec{
				Mode: v1alpha1.EnforcementIngressPolicy,
				TargetRef: &v1alpha1.ObjectRef{
					Kind: "Ingress",
					Name: "web-ing",
				},
			},
		},
	}
	if err := enf.Sync(ctx, ingressPolicy, []string{"203.0.113.1"}); err == nil {
		t.Fatal("expected Sync to fail for unsupported targetRef kind Ingress")
	}
	if err := enf.Cleanup(ctx, ingressPolicy); err != nil {
		t.Fatalf("expected Cleanup to ignore non-GatewayPolicy targetRef, got: %v", err)
	}

	// Missing targetRef is a no-op on Cleanup and errors on Sync.
	noRefPolicy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "noref-jail", Namespace: "default"},
	}
	if err := enf.Sync(ctx, noRefPolicy, []string{"203.0.113.1"}); err == nil {
		t.Fatal("expected Sync to fail when targetRef is nil")
	}
	if err := enf.Cleanup(ctx, noRefPolicy); err != nil {
		t.Fatalf("expected Cleanup with nil targetRef to succeed, got: %v", err)
	}

	// NotFound target on Cleanup is a no-op.
	missingSP := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "missing-sp", Namespace: "default"},
		Spec: v1alpha1.BanPolicySpec{
			Enforcement: v1alpha1.EnforcementSpec{
				Mode: v1alpha1.EnforcementGatewayPolicy,
				TargetRef: &v1alpha1.ObjectRef{
					Kind: "SecurityPolicy",
					Name: "does-not-exist",
				},
			},
		},
	}
	if err := enf.Cleanup(ctx, missingSP); err != nil {
		t.Fatalf("expected Cleanup on missing SecurityPolicy to succeed, got: %v", err)
	}
}
