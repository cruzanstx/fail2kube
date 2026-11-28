package enforcer

import (
	"context"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
)

func newTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatalf("add corev1 scheme: %v", err)
	}
	if err := networkingv1.AddToScheme(s); err != nil {
		t.Fatalf("add networkingv1 scheme: %v", err)
	}
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatalf("add v1alpha1 scheme: %v", err)
	}
	return s
}

func TestNormalizeCIDR(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		wantCIDR string
		wantV6   bool
		wantErr  bool
	}{
		{
			name:     "bare IPv4",
			raw:      "203.0.113.42",
			wantCIDR: "203.0.113.42/32",
			wantV6:   false,
		},
		{
			name:     "IPv4 CIDR host bits masked",
			raw:      "198.51.100.77/24",
			wantCIDR: "198.51.100.0/24",
			wantV6:   false,
		},
		{
			name:     "bare IPv6",
			raw:      "2001:db8::1",
			wantCIDR: "2001:db8::1/128",
			wantV6:   true,
		},
		{
			name:     "IPv6 CIDR host bits masked",
			raw:      "2001:db8:abcd::42/48",
			wantCIDR: "2001:db8:abcd::/48",
			wantV6:   true,
		},
		{
			name:     "IPv4-mapped IPv6 bare addr unmapped to IPv4",
			raw:      "::ffff:203.0.113.9",
			wantCIDR: "203.0.113.9/32",
			wantV6:   false,
		},
		{
			name:     "IPv4-mapped IPv6 prefix unmapped to IPv4",
			raw:      "::ffff:192.0.2.55/120",
			wantCIDR: "192.0.2.0/24",
			wantV6:   false,
		},
		{
			name:    "invalid IP",
			raw:     "not-an-ip",
			wantErr: true,
		},
		{
			name:    "invalid CIDR prefix length",
			raw:     "203.0.113.1/33",
			wantErr: true,
		},
		{
			name:    "empty string",
			raw:     "",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotCIDR, gotV6, err := NormalizeCIDR(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got nil (%q)", tc.raw, gotCIDR)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.raw, err)
			}
			if gotCIDR != tc.wantCIDR || gotV6 != tc.wantV6 {
				t.Fatalf("NormalizeCIDR(%q) = (%q, %v), want (%q, %v)", tc.raw, gotCIDR, gotV6, tc.wantCIDR, tc.wantV6)
			}
		})
	}
}

func TestSplitAndSortCIDRs(t *testing.T) {
	v4, v6, err := SplitAndSortCIDRs([]string{
		"203.0.113.42",
		"::ffff:203.0.113.42",
		"198.51.100.77/24",
		"198.51.100.12/24",
		"2001:db8::2",
		"2001:db8::1/128",
		"2001:db8::2",
	})
	if err != nil {
		t.Fatalf("SplitAndSortCIDRs failed: %v", err)
	}

	wantV4 := []string{"198.51.100.0/24", "203.0.113.42/32"}
	wantV6 := []string{"2001:db8::1/128", "2001:db8::2/128"}
	if !slices.Equal(v4, wantV4) {
		t.Fatalf("v4 = %v, want %v", v4, wantV4)
	}
	if !slices.Equal(v6, wantV6) {
		t.Fatalf("v6 = %v, want %v", v6, wantV6)
	}

	if _, _, err := SplitAndSortCIDRs([]string{"203.0.113.1", "bad-cidr"}); err == nil {
		t.Fatal("expected error for invalid entry in SplitAndSortCIDRs")
	}
}

func TestNetworkPolicyEnforcerSyncAndCleanup(t *testing.T) {
	scheme := newTestScheme(t)
	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "web-jail",
			Namespace: "default",
			UID:       types.UID("policy-uid-1"),
		},
		Spec: v1alpha1.BanPolicySpec{
			Selector: metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "web"},
			},
			Enforcement: v1alpha1.EnforcementSpec{
				Mode: v1alpha1.EnforcementNetworkPolicy,
				TargetPodSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{"app": "edge-proxy"},
				},
			},
		},
	}

	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(policy).Build()
	enf := &NetworkPolicyEnforcer{Client: c, Scheme: scheme}
	ctx := context.Background()

	// Sync dual-stack IPv4 + IPv6 bans.
	if err := enf.Sync(ctx, policy, []string{"203.0.113.5", "2001:db8::9", "198.51.100.3"}); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}

	var np networkingv1.NetworkPolicy
	key := types.NamespacedName{Name: "fail2kube-web-jail", Namespace: "default"}
	if err := c.Get(ctx, key, &np); err != nil {
		t.Fatalf("expected managed NetworkPolicy to exist: %v", err)
	}

	// Verify TargetPodSelector override took precedence over Selector.
	if np.Spec.PodSelector.MatchLabels["app"] != "edge-proxy" {
		t.Fatalf("expected target podSelector app=edge-proxy, got %v", np.Spec.PodSelector.MatchLabels)
	}
	if len(np.OwnerReferences) != 1 || np.OwnerReferences[0].Name != "web-jail" {
		t.Fatalf("expected controller ownerReference to web-jail, got %v", np.OwnerReferences)
	}
	if len(np.Spec.Ingress) != 1 || len(np.Spec.Ingress[0].From) != 2 {
		t.Fatalf("expected 2 dual-stack peers, got %+v", np.Spec.Ingress)
	}
	v4Peer := np.Spec.Ingress[0].From[0].IPBlock
	v6Peer := np.Spec.Ingress[0].From[1].IPBlock
	if v4Peer.CIDR != "0.0.0.0/0" || !slices.Equal(v4Peer.Except, []string{"198.51.100.3/32", "203.0.113.5/32"}) {
		t.Fatalf("unexpected IPv4 peer: %+v", v4Peer)
	}
	if v6Peer.CIDR != "::/0" || !slices.Equal(v6Peer.Except, []string{"2001:db8::9/128"}) {
		t.Fatalf("unexpected IPv6 peer: %+v", v6Peer)
	}

	// Sync with empty list should delete the managed NetworkPolicy.
	if err := enf.Sync(ctx, policy, nil); err != nil {
		t.Fatalf("Sync empty failed: %v", err)
	}
	if err := c.Get(ctx, key, &np); !apierrors.IsNotFound(err) {
		t.Fatalf("expected NetworkPolicy to be deleted on empty sync, got err=%v", err)
	}

	// Cleanup when already deleted should be a no-op.
	if err := enf.Cleanup(ctx, policy); err != nil {
		t.Fatalf("Cleanup when absent should not error: %v", err)
	}
}

func TestDetectNetworkPolicyConflicts(t *testing.T) {
	scheme := newTestScheme(t)
	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "demo-auth-policy",
			Namespace: "demo",
		},
		Spec: v1alpha1.BanPolicySpec{
			Selector: metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "demo-auth"},
			},
			Enforcement: v1alpha1.EnforcementSpec{
				Mode: v1alpha1.EnforcementNetworkPolicy,
			},
		},
	}

	// 1. Self-managed NetworkPolicy — MUST be excluded.
	selfNP := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "fail2kube-demo-auth-policy", Namespace: "demo"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "demo-auth"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{From: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0", Except: []string{"1.2.3.4/32"}}}}},
			},
		},
	}

	// 2. Overlapping allow-all IPv4 NetworkPolicy — CONFLICT.
	allowAllV4 := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-all-v4", Namespace: "demo"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "demo-auth"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{From: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0"}}}},
			},
		},
	}

	// 3. Empty podSelector ({}) with empty `from: []` (unrestricted ingress) — CONFLICT.
	emptyFromGlobal := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-any-namespace-wide", Namespace: "demo"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{{}},
		},
	}

	// 4. Overlapping allow-all IPv6 NetworkPolicy — CONFLICT.
	allowAllV6 := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-all-v6", Namespace: "demo"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "demo-auth"}},
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{From: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "::/0"}}}},
			},
		},
	}

	// 5. Safe restricted NetworkPolicy (specific CIDR only) — NO conflict.
	safeRestricted := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-internal-only", Namespace: "demo"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "demo-auth"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{From: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.0/8"}}}},
			},
		},
	}

	// 6. Safe default-deny NetworkPolicy (ingress: []) — NO conflict.
	defaultDeny := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "default-deny-ingress", Namespace: "demo"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress:     nil,
		},
	}

	// 7. Disjoint podSelector (different app label) — NO conflict.
	otherApp := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-other-app", Namespace: "demo"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "payments"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{{}},
		},
	}

	// 8. Egress-only NetworkPolicy — NO conflict.
	egressOnly := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "egress-only", Namespace: "demo"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{{}},
		},
	}

	// 9. Policy in another namespace — NO conflict.
	otherNS := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "other-ns-allow-all", Namespace: "other"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{{}},
		},
	}

	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		policy, selfNP, allowAllV4, emptyFromGlobal, allowAllV6,
		safeRestricted, defaultDeny, otherApp, egressOnly, otherNS,
	).Build()

	conflicts, err := DetectNetworkPolicyConflicts(context.Background(), c, policy)
	if err != nil {
		t.Fatalf("DetectNetworkPolicyConflicts failed: %v", err)
	}

	want := []string{"allow-all-v4", "allow-all-v6", "allow-any-namespace-wide"}
	if !slices.Equal(conflicts, want) {
		t.Fatalf("conflicts = %v, want %v", conflicts, want)
	}
}

func TestIngressEnforcerSyncUpdateAndCleanup(t *testing.T) {
	scheme := newTestScheme(t)
	ing := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "web-ingress",
			Namespace: "default",
			Annotations: map[string]string{
				"kubernetes.io/ingress.class": "nginx",
			},
		},
	}
	policy := &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "ingress-jail",
			Namespace: "default",
		},
		Spec: v1alpha1.BanPolicySpec{
			Enforcement: v1alpha1.EnforcementSpec{
				Mode: v1alpha1.EnforcementIngressPolicy,
				TargetRef: &v1alpha1.ObjectRef{
					Kind: "Ingress",
					Name: "web-ingress",
				},
			},
		},
	}

	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(ing, policy).Build()
	enf := &IngressEnforcer{Client: c}
	ctx := context.Background()

	// Initial Sync sets default annotation while preserving existing annotations.
	if err := enf.Sync(ctx, policy, []string{"203.0.113.10", "198.51.100.5", "2001:db8::1"}); err != nil {
		t.Fatalf("IngressEnforcer.Sync failed: %v", err)
	}

	var got networkingv1.Ingress
	key := types.NamespacedName{Name: "web-ingress", Namespace: "default"}
	if err := c.Get(ctx, key, &got); err != nil {
		t.Fatalf("get Ingress: %v", err)
	}
	wantVal := "198.51.100.5/32,203.0.113.10/32,2001:db8::1/128"
	if got.Annotations[v1alpha1.DefaultIngressDenylistAnnotation] != wantVal {
		t.Fatalf("annotation = %q, want %q", got.Annotations[v1alpha1.DefaultIngressDenylistAnnotation], wantVal)
	}
	if got.Annotations["kubernetes.io/ingress.class"] != "nginx" {
		t.Fatalf("existing annotation was clobbered: %v", got.Annotations)
	}

	// Update with fewer IPs updates the annotation cleanly.
	if err := enf.Sync(ctx, policy, []string{"203.0.113.10"}); err != nil {
		t.Fatalf("IngressEnforcer.Sync update failed: %v", err)
	}
	if err := c.Get(ctx, key, &got); err != nil {
		t.Fatalf("get Ingress: %v", err)
	}
	if got.Annotations[v1alpha1.DefaultIngressDenylistAnnotation] != "203.0.113.10/32" {
		t.Fatalf("updated annotation = %q, want %q", got.Annotations[v1alpha1.DefaultIngressDenylistAnnotation], "203.0.113.10/32")
	}

	// Empty Sync removes the denylist annotation while preserving other annotations.
	if err := enf.Sync(ctx, policy, nil); err != nil {
		t.Fatalf("IngressEnforcer.Sync empty failed: %v", err)
	}
	if err := c.Get(ctx, key, &got); err != nil {
		t.Fatalf("get Ingress: %v", err)
	}
	if _, exists := got.Annotations[v1alpha1.DefaultIngressDenylistAnnotation]; exists {
		t.Fatalf("expected denylist annotation to be removed, got %v", got.Annotations)
	}
	if got.Annotations["kubernetes.io/ingress.class"] != "nginx" {
		t.Fatalf("existing annotation was clobbered on cleanup: %v", got.Annotations)
	}

	// Custom annotation key support.
	policy.Spec.Enforcement.IngressDenylistAnnotation = "custom.ingress.io/blocklist"
	if err := enf.Sync(ctx, policy, []string{"192.0.2.8"}); err != nil {
		t.Fatalf("custom annotation Sync failed: %v", err)
	}
	if err := c.Get(ctx, key, &got); err != nil {
		t.Fatalf("get Ingress: %v", err)
	}
	if got.Annotations["custom.ingress.io/blocklist"] != "192.0.2.8/32" {
		t.Fatalf("custom annotation = %q, want %q", got.Annotations["custom.ingress.io/blocklist"], "192.0.2.8/32")
	}
	if err := enf.Cleanup(ctx, policy); err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}
	if err := c.Get(ctx, key, &got); err != nil {
		t.Fatalf("get Ingress: %v", err)
	}
	if _, exists := got.Annotations["custom.ingress.io/blocklist"]; exists {
		t.Fatalf("expected custom denylist annotation to be removed, got %v", got.Annotations)
	}
}
