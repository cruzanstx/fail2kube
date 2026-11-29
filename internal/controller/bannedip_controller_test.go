package controller

import (
	"fmt"
	"slices"
	"testing"
	"time"

	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
	"github.com/cruzanstx/fail2kube/internal/enforcer"
)

func newBaseBanPolicy(ns, name string, mode v1alpha1.EnforcementMode) *v1alpha1.BanPolicy {
	return &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ns,
		},
		Spec: v1alpha1.BanPolicySpec{
			Selector: metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "demo-app"},
			},
			Detection: v1alpha1.DetectionSpec{
				Pattern: `failed login from (?P<ip>\S+)`,
			},
			Threshold: v1alpha1.ThresholdSpec{
				MaxRetry:    3,
				FindTime:    metav1.Duration{Duration: 10 * time.Second},
				BanDuration: metav1.Duration{Duration: 30 * time.Second},
			},
			Enforcement: v1alpha1.EnforcementSpec{
				Mode: mode,
			},
			MaxActiveBans: 50,
		},
	}
}

func TestBannedIP_DualStackNetworkPolicyLifecycle(t *testing.T) {
	ns := createTestNamespace(t, "bip-dualstack")
	policy := newBaseBanPolicy(ns, "auth-policy", v1alpha1.EnforcementNetworkPolicy)
	if err := k8sClient.Create(suiteCtx, policy); err != nil {
		t.Fatalf("create BanPolicy: %v", err)
	}

	expires := metav1.NewTime(time.Now().Add(5 * time.Minute))
	banV4 := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "ban-v4", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "203.0.113.42",
			PolicyName: policy.Name,
			ExpiresAt:  &expires,
			Reason:     "test ipv4 ban",
			Source:     v1alpha1.BanSourceDetected,
		},
	}
	banV6 := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "ban-v6", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "2001:db8::7",
			PolicyName: policy.Name,
			ExpiresAt:  &expires,
			Reason:     "test ipv6 ban",
			Source:     v1alpha1.BanSourceDetected,
		},
	}
	if err := k8sClient.Create(suiteCtx, banV4); err != nil {
		t.Fatalf("create IPv4 BannedIP: %v", err)
	}
	if err := k8sClient.Create(suiteCtx, banV6); err != nil {
		t.Fatalf("create IPv6 BannedIP: %v", err)
	}

	npKey := types.NamespacedName{Name: enforcer.ManagedNetworkPolicyName(policy), Namespace: ns}

	// Verify both BannedIPs become enforced and dual-stack NetworkPolicy contains both CIDRs.
	eventually(t, 15*time.Second, 150*time.Millisecond, "dual-stack NetworkPolicy synced", func() error {
		var np networkingv1.NetworkPolicy
		if err := k8sClient.Get(suiteCtx, npKey, &np); err != nil {
			return err
		}
		if np.Labels["app.kubernetes.io/managed-by"] != "fail2kube" {
			return fmt.Errorf("unexpected managed-by label: %v", np.Labels)
		}
		if len(np.OwnerReferences) == 0 || np.OwnerReferences[0].Name != policy.Name {
			return fmt.Errorf("expected ownerReference to %s, got %+v", policy.Name, np.OwnerReferences)
		}
		if len(np.Spec.Ingress) != 1 || len(np.Spec.Ingress[0].From) != 2 {
			return fmt.Errorf("expected 2 dual-stack peers, got %+v", np.Spec.Ingress)
		}
		var sawV4, sawV6 bool
		for _, peer := range np.Spec.Ingress[0].From {
			if peer.IPBlock == nil {
				continue
			}
			if peer.IPBlock.CIDR == "0.0.0.0/0" && slices.Equal(peer.IPBlock.Except, []string{"203.0.113.42/32"}) {
				sawV4 = true
			}
			if peer.IPBlock.CIDR == "::/0" && slices.Equal(peer.IPBlock.Except, []string{"2001:db8::7/128"}) {
				sawV6 = true
			}
		}
		if !sawV4 || !sawV6 {
			return fmt.Errorf("missing expected dual-stack peers: %+v", np.Spec.Ingress[0].From)
		}
		return nil
	})

	for _, name := range []string{"ban-v4", "ban-v6"} {
		eventually(t, 10*time.Second, 100*time.Millisecond, "BannedIP "+name+" enforced status", func() error {
			var b v1alpha1.BannedIP
			if err := k8sClient.Get(suiteCtx, types.NamespacedName{Name: name, Namespace: ns}, &b); err != nil {
				return err
			}
			if !b.Status.Enforced || b.Status.EnforcedAt == nil {
				return fmt.Errorf("expected Enforced=true with EnforcedAt, got %+v", b.Status)
			}
			cond := meta.FindStatusCondition(b.Status.Conditions, "Ready")
			if cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != "Enforced" {
				return fmt.Errorf("unexpected Ready condition: %+v", cond)
			}
			return nil
		})
	}

	// Partial unban: delete IPv4 BannedIP, verify NetworkPolicy retains only IPv6 CIDR.
	if err := k8sClient.Delete(suiteCtx, banV4); err != nil {
		t.Fatalf("delete IPv4 BannedIP: %v", err)
	}
	eventually(t, 15*time.Second, 150*time.Millisecond, "partial unban removes IPv4 from NetworkPolicy", func() error {
		var b v1alpha1.BannedIP
		if err := k8sClient.Get(suiteCtx, types.NamespacedName{Name: "ban-v4", Namespace: ns}, &b); !apierrors.IsNotFound(err) {
			return fmt.Errorf("ban-v4 still exists (err=%v)", err)
		}
		var np networkingv1.NetworkPolicy
		if err := k8sClient.Get(suiteCtx, npKey, &np); err != nil {
			return err
		}
		if len(np.Spec.Ingress) != 1 || len(np.Spec.Ingress[0].From) != 1 {
			return fmt.Errorf("expected 1 peer after partial unban, got %+v", np.Spec.Ingress)
		}
		ib := np.Spec.Ingress[0].From[0].IPBlock
		if ib == nil || ib.CIDR != "::/0" || !slices.Equal(ib.Except, []string{"2001:db8::7/128"}) {
			return fmt.Errorf("expected only IPv6 peer, got %+v", ib)
		}
		return nil
	})

	// Full unban: delete IPv6 BannedIP, verify managed NetworkPolicy is automatically deleted.
	if err := k8sClient.Delete(suiteCtx, banV6); err != nil {
		t.Fatalf("delete IPv6 BannedIP: %v", err)
	}
	eventually(t, 15*time.Second, 150*time.Millisecond, "NetworkPolicy deleted when last ban removed", func() error {
		var np networkingv1.NetworkPolicy
		err := k8sClient.Get(suiteCtx, npKey, &np)
		if !apierrors.IsNotFound(err) {
			return fmt.Errorf("expected NetworkPolicy NotFound, got err=%v", err)
		}
		return nil
	})
}

func TestBannedIP_TTLExpiration(t *testing.T) {
	ns := createTestNamespace(t, "bip-ttl")
	policy := newBaseBanPolicy(ns, "ttl-policy", v1alpha1.EnforcementNetworkPolicy)
	if err := k8sClient.Create(suiteCtx, policy); err != nil {
		t.Fatalf("create BanPolicy: %v", err)
	}

	expires := metav1.NewTime(time.Now().Add(2 * time.Second))
	ban := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "short-ban", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "198.51.100.25",
			PolicyName: policy.Name,
			ExpiresAt:  &expires,
			Reason:     "short TTL test",
			Source:     v1alpha1.BanSourceDetected,
		},
	}
	if err := k8sClient.Create(suiteCtx, ban); err != nil {
		t.Fatalf("create BannedIP: %v", err)
	}

	banKey := types.NamespacedName{Name: ban.Name, Namespace: ns}
	npKey := types.NamespacedName{Name: enforcer.ManagedNetworkPolicyName(policy), Namespace: ns}

	// First verify it gets enforced.
	eventually(t, 10*time.Second, 100*time.Millisecond, "short ban enforced before expiry", func() error {
		var np networkingv1.NetworkPolicy
		return k8sClient.Get(suiteCtx, npKey, &np)
	})

	// Then wait for automatic TTL expiration to remove both BannedIP and NetworkPolicy.
	eventually(t, 15*time.Second, 200*time.Millisecond, "short ban auto-expired and cleaned up", func() error {
		var b v1alpha1.BannedIP
		if err := k8sClient.Get(suiteCtx, banKey, &b); !apierrors.IsNotFound(err) {
			return fmt.Errorf("expected BannedIP NotFound after TTL, got err=%v", err)
		}
		var np networkingv1.NetworkPolicy
		if err := k8sClient.Get(suiteCtx, npKey, &np); !apierrors.IsNotFound(err) {
			return fmt.Errorf("expected NetworkPolicy NotFound after TTL, got err=%v", err)
		}
		return nil
	})
}

func TestBannedIP_PermanentManualBan(t *testing.T) {
	ns := createTestNamespace(t, "bip-perm")
	policy := newBaseBanPolicy(ns, "perm-policy", v1alpha1.EnforcementNetworkPolicy)
	if err := k8sClient.Create(suiteCtx, policy); err != nil {
		t.Fatalf("create BanPolicy: %v", err)
	}

	ban := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "manual-perm", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "192.0.2.99",
			PolicyName: policy.Name,
			ExpiresAt:  nil, // permanent ban
			Reason:     "manual permanent block",
			Source:     v1alpha1.BanSourceManual,
		},
	}
	if err := k8sClient.Create(suiteCtx, ban); err != nil {
		t.Fatalf("create permanent BannedIP: %v", err)
	}

	banKey := types.NamespacedName{Name: ban.Name, Namespace: ns}
	npKey := types.NamespacedName{Name: enforcer.ManagedNetworkPolicyName(policy), Namespace: ns}

	eventually(t, 15*time.Second, 150*time.Millisecond, "permanent manual ban enforced", func() error {
		var b v1alpha1.BannedIP
		if err := k8sClient.Get(suiteCtx, banKey, &b); err != nil {
			return err
		}
		if !b.Status.Enforced {
			return fmt.Errorf("expected Enforced=true")
		}
		var np networkingv1.NetworkPolicy
		if err := k8sClient.Get(suiteCtx, npKey, &np); err != nil {
			return err
		}
		if len(np.Spec.Ingress) != 1 || len(np.Spec.Ingress[0].From) != 1 {
			return fmt.Errorf("unexpected peers: %+v", np.Spec.Ingress)
		}
		ib := np.Spec.Ingress[0].From[0].IPBlock
		if ib == nil || !slices.Equal(ib.Except, []string{"192.0.2.99/32"}) {
			return fmt.Errorf("unexpected ipBlock: %+v", ib)
		}
		return nil
	})

	// Ensure permanent ban stays enforced and is not expired.
	consistently(t, 1500*time.Millisecond, 250*time.Millisecond, "permanent ban remains active", func() error {
		var b v1alpha1.BannedIP
		if err := k8sClient.Get(suiteCtx, banKey, &b); err != nil {
			return err
		}
		if !b.DeletionTimestamp.IsZero() {
			return fmt.Errorf("permanent ban unexpectedly marked for deletion")
		}
		return nil
	})

	// Manual delete cleans up BannedIP and NetworkPolicy.
	if err := k8sClient.Delete(suiteCtx, ban); err != nil {
		t.Fatalf("delete permanent BannedIP: %v", err)
	}
	eventually(t, 15*time.Second, 150*time.Millisecond, "manual delete cleans up permanent ban", func() error {
		var b v1alpha1.BannedIP
		if err := k8sClient.Get(suiteCtx, banKey, &b); !apierrors.IsNotFound(err) {
			return fmt.Errorf("BannedIP still present: %v", err)
		}
		var np networkingv1.NetworkPolicy
		if err := k8sClient.Get(suiteCtx, npKey, &np); !apierrors.IsNotFound(err) {
			return fmt.Errorf("NetworkPolicy still present: %v", err)
		}
		return nil
	})
}

func TestBannedIP_DryRunMode(t *testing.T) {
	ns := createTestNamespace(t, "bip-dryrun")
	policy := newBaseBanPolicy(ns, "dryrun-policy", v1alpha1.EnforcementDryRun)
	if err := k8sClient.Create(suiteCtx, policy); err != nil {
		t.Fatalf("create DryRun BanPolicy: %v", err)
	}

	expires := metav1.NewTime(time.Now().Add(5 * time.Minute))
	ban := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "dryrun-ban", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "203.0.113.77",
			PolicyName: policy.Name,
			ExpiresAt:  &expires,
		},
	}
	if err := k8sClient.Create(suiteCtx, ban); err != nil {
		t.Fatalf("create BannedIP: %v", err)
	}

	banKey := types.NamespacedName{Name: ban.Name, Namespace: ns}
	npKey := types.NamespacedName{Name: enforcer.ManagedNetworkPolicyName(policy), Namespace: ns}

	eventually(t, 15*time.Second, 150*time.Millisecond, "DryRun status recorded on BannedIP", func() error {
		var b v1alpha1.BannedIP
		if err := k8sClient.Get(suiteCtx, banKey, &b); err != nil {
			return err
		}
		if b.Status.Enforced {
			return fmt.Errorf("expected Enforced=false in DryRun mode")
		}
		cond := meta.FindStatusCondition(b.Status.Conditions, "Ready")
		if cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != "DryRun" {
			return fmt.Errorf("expected Ready=True Reason=DryRun, got %+v", cond)
		}
		return nil
	})

	consistently(t, 1500*time.Millisecond, 250*time.Millisecond, "no NetworkPolicy created in DryRun mode", func() error {
		var np networkingv1.NetworkPolicy
		err := k8sClient.Get(suiteCtx, npKey, &np)
		if !apierrors.IsNotFound(err) {
			return fmt.Errorf("expected no NetworkPolicy in DryRun mode, got err=%v", err)
		}
		return nil
	})
}

func TestBannedIP_OrphanedCleanup(t *testing.T) {
	ns := createTestNamespace(t, "bip-orphan")
	expires := metav1.NewTime(time.Now().Add(5 * time.Minute))
	orphan := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "orphan-ban", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "198.51.100.88",
			PolicyName: "nonexistent-policy",
			ExpiresAt:  &expires,
		},
	}
	if err := k8sClient.Create(suiteCtx, orphan); err != nil {
		t.Fatalf("create orphan BannedIP: %v", err)
	}

	eventually(t, 15*time.Second, 150*time.Millisecond, "orphaned BannedIP deleted", func() error {
		var b v1alpha1.BannedIP
		err := k8sClient.Get(suiteCtx, types.NamespacedName{Name: orphan.Name, Namespace: ns}, &b)
		if !apierrors.IsNotFound(err) {
			return fmt.Errorf("expected orphaned BannedIP NotFound, got err=%v", err)
		}
		return nil
	})
}

func TestBannedIP_IngressPolicyEnforcer(t *testing.T) {
	ns := createTestNamespace(t, "bip-ingress")

	pathType := networkingv1.PathTypePrefix
	ing := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "demo-ingress",
			Namespace: ns,
			Annotations: map[string]string{
				"custom.io/keep": "true",
			},
		},
		Spec: networkingv1.IngressSpec{
			Rules: []networkingv1.IngressRule{
				{
					Host: "demo.example.io",
					IngressRuleValue: networkingv1.IngressRuleValue{
						HTTP: &networkingv1.HTTPIngressRuleValue{
							Paths: []networkingv1.HTTPIngressPath{
								{
									Path:     "/",
									PathType: &pathType,
									Backend: networkingv1.IngressBackend{
										Service: &networkingv1.IngressServiceBackend{
											Name: "demo-svc",
											Port: networkingv1.ServiceBackendPort{Number: 80},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}
	if err := k8sClient.Create(suiteCtx, ing); err != nil {
		t.Fatalf("create Ingress: %v", err)
	}

	policy := newBaseBanPolicy(ns, "ingress-policy", v1alpha1.EnforcementIngressPolicy)
	policy.Spec.Enforcement.TargetRef = &v1alpha1.ObjectRef{
		APIVersion: "networking.k8s.io/v1",
		Kind:       "Ingress",
		Name:       ing.Name,
	}
	if err := k8sClient.Create(suiteCtx, policy); err != nil {
		t.Fatalf("create Ingress BanPolicy: %v", err)
	}

	expires := metav1.NewTime(time.Now().Add(5 * time.Minute))
	ban1 := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "ing-ban-1", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "198.51.100.10",
			PolicyName: policy.Name,
			ExpiresAt:  &expires,
		},
	}
	ban2 := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "ing-ban-2", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "2001:db8::99",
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

	ingKey := types.NamespacedName{Name: ing.Name, Namespace: ns}
	annKey := v1alpha1.DefaultIngressDenylistAnnotation

	eventually(t, 15*time.Second, 150*time.Millisecond, "Ingress denylist annotation synced with both CIDRs", func() error {
		var cur networkingv1.Ingress
		if err := k8sClient.Get(suiteCtx, ingKey, &cur); err != nil {
			return err
		}
		if cur.Annotations["custom.io/keep"] != "true" {
			return fmt.Errorf("unrelated annotation lost: %v", cur.Annotations)
		}
		want := "198.51.100.10/32,2001:db8::99/128"
		if got := cur.Annotations[annKey]; got != want {
			return fmt.Errorf("denylist annotation = %q, want %q", got, want)
		}
		return nil
	})

	// Delete first ban -> annotation updates to second CIDR only.
	if err := k8sClient.Delete(suiteCtx, ban1); err != nil {
		t.Fatalf("delete ban1: %v", err)
	}
	eventually(t, 15*time.Second, 150*time.Millisecond, "Ingress denylist updated after partial unban", func() error {
		var cur networkingv1.Ingress
		if err := k8sClient.Get(suiteCtx, ingKey, &cur); err != nil {
			return err
		}
		if got := cur.Annotations[annKey]; got != "2001:db8::99/128" {
			return fmt.Errorf("denylist annotation = %q, want %q", got, "2001:db8::99/128")
		}
		return nil
	})

	// Delete last ban -> denylist annotation removed while unrelated annotations stay intact.
	if err := k8sClient.Delete(suiteCtx, ban2); err != nil {
		t.Fatalf("delete ban2: %v", err)
	}
	eventually(t, 15*time.Second, 150*time.Millisecond, "Ingress denylist annotation cleaned up when empty", func() error {
		var cur networkingv1.Ingress
		if err := k8sClient.Get(suiteCtx, ingKey, &cur); err != nil {
			return err
		}
		if _, exists := cur.Annotations[annKey]; exists {
			return fmt.Errorf("expected denylist annotation removed, still %q", cur.Annotations[annKey])
		}
		if cur.Annotations["custom.io/keep"] != "true" {
			return fmt.Errorf("unrelated annotation lost during cleanup: %v", cur.Annotations)
		}
		return nil
	})
}

func TestBannedIP_GatewayPolicyEnforcer_SecurityPolicy(t *testing.T) {
	ns := createTestNamespace(t, "bip-gw-sp")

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
				"name":      "demo-security-policy",
				"namespace": ns,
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
	if err := k8sClient.Create(suiteCtx, sp); err != nil {
		t.Fatalf("create SecurityPolicy: %v", err)
	}

	policy := newBaseBanPolicy(ns, "gw-sp-policy", v1alpha1.EnforcementGatewayPolicy)
	policy.Spec.Enforcement.TargetRef = &v1alpha1.ObjectRef{
		APIVersion: "gateway.envoyproxy.io/v1alpha1",
		Kind:       "SecurityPolicy",
		Name:       "demo-security-policy",
	}
	if err := k8sClient.Create(suiteCtx, policy); err != nil {
		t.Fatalf("create GatewayPolicy BanPolicy: %v", err)
	}
	waitForPolicyReady(t, ns, policy.Name)

	expires := metav1.NewTime(time.Now().Add(5 * time.Minute))
	ban1 := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "gw-ban-1", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "203.0.113.42",
			PolicyName: policy.Name,
			ExpiresAt:  &expires,
		},
	}
	ban2 := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "gw-ban-2", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "2001:db8::5",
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

	spKey := types.NamespacedName{Name: "demo-security-policy", Namespace: ns}
	managedRuleName := enforcer.ManagedGatewayRuleName(policy)

	eventually(t, 15*time.Second, 150*time.Millisecond, "SecurityPolicy synced with managed Deny rule", func() error {
		cur := &unstructured.Unstructured{}
		cur.SetGroupVersionKind(spGVK)
		if err := k8sClient.Get(suiteCtx, spKey, cur); err != nil {
			return err
		}
		rules, _, _ := unstructured.NestedSlice(cur.Object, "spec", "authorization", "rules")
		if len(rules) != 2 {
			return fmt.Errorf("expected 2 rules, got %+v", rules)
		}
		managed := rules[0].(map[string]any)
		if managed["name"] != managedRuleName || managed["action"] != "Deny" {
			return fmt.Errorf("unexpected managed rule: %+v", managed)
		}
		cidrs, _, _ := unstructured.NestedStringSlice(managed, "principal", "clientCIDRs")
		want := []string{"203.0.113.42/32", "2001:db8::5/128"}
		if !slices.Equal(cidrs, want) {
			return fmt.Errorf("clientCIDRs = %v, want %v", cidrs, want)
		}
		if rules[1].(map[string]any)["name"] != "allow-internal" {
			return fmt.Errorf("user rule lost: %+v", rules)
		}
		return nil
	})

	// Switch policy to DryRun -> managed rule removed, user rule preserved, BannedIP becomes DryRun.
	var latestPolicy v1alpha1.BanPolicy
	if err := k8sClient.Get(suiteCtx, types.NamespacedName{Name: policy.Name, Namespace: ns}, &latestPolicy); err != nil {
		t.Fatalf("get BanPolicy: %v", err)
	}
	latestPolicy.Spec.Enforcement.Mode = v1alpha1.EnforcementDryRun
	if err := k8sClient.Update(suiteCtx, &latestPolicy); err != nil {
		t.Fatalf("switch BanPolicy to DryRun: %v", err)
	}

	eventually(t, 15*time.Second, 150*time.Millisecond, "SecurityPolicy cleaned up on DryRun switch", func() error {
		cur := &unstructured.Unstructured{}
		cur.SetGroupVersionKind(spGVK)
		if err := k8sClient.Get(suiteCtx, spKey, cur); err != nil {
			return err
		}
		rules, _, _ := unstructured.NestedSlice(cur.Object, "spec", "authorization", "rules")
		if len(rules) != 1 || rules[0].(map[string]any)["name"] != "allow-internal" {
			return fmt.Errorf("expected only user rule after DryRun cleanup, got %+v", rules)
		}
		var b v1alpha1.BannedIP
		if err := k8sClient.Get(suiteCtx, types.NamespacedName{Name: "gw-ban-1", Namespace: ns}, &b); err != nil {
			return err
		}
		if b.Status.Enforced {
			return fmt.Errorf("expected Enforced=false after DryRun switch")
		}
		return nil
	})
}

func TestBannedIP_GatewayPolicyEnforcer_CiliumNetworkPolicy(t *testing.T) {
	ns := createTestNamespace(t, "bip-gw-cnp")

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
				"name":      "demo-cnp",
				"namespace": ns,
			},
			"spec": map[string]any{
				"endpointSelector": map[string]any{
					"matchLabels": map[string]any{"app": "demo-app"},
				},
				"ingressDeny": []any{
					map[string]any{
						"fromCIDR": []any{"192.0.2.0/24"},
					},
				},
			},
		},
	}
	if err := k8sClient.Create(suiteCtx, cnp); err != nil {
		t.Fatalf("create CiliumNetworkPolicy: %v", err)
	}

	policy := newBaseBanPolicy(ns, "gw-cnp-policy", v1alpha1.EnforcementGatewayPolicy)
	policy.Spec.Enforcement.TargetRef = &v1alpha1.ObjectRef{
		APIVersion: "cilium.io/v2",
		Kind:       "CiliumNetworkPolicy",
		Name:       "demo-cnp",
	}
	if err := k8sClient.Create(suiteCtx, policy); err != nil {
		t.Fatalf("create Cilium BanPolicy: %v", err)
	}
	waitForPolicyReady(t, ns, policy.Name)

	expires := metav1.NewTime(time.Now().Add(5 * time.Minute))
	ban := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "cnp-ban-1", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "198.51.100.77",
			PolicyName: policy.Name,
			ExpiresAt:  &expires,
		},
	}
	if err := k8sClient.Create(suiteCtx, ban); err != nil {
		t.Fatalf("create ban: %v", err)
	}

	cnpKey := types.NamespacedName{Name: "demo-cnp", Namespace: ns}
	eventually(t, 15*time.Second, 150*time.Millisecond, "CiliumNetworkPolicy synced with managed ingressDeny", func() error {
		cur := &unstructured.Unstructured{}
		cur.SetGroupVersionKind(cnpGVK)
		if err := k8sClient.Get(suiteCtx, cnpKey, cur); err != nil {
			return err
		}
		denyRules, _, _ := unstructured.NestedSlice(cur.Object, "spec", "ingressDeny")
		if len(denyRules) != 2 {
			return fmt.Errorf("expected 2 ingressDeny rules, got %+v", denyRules)
		}
		managedCIDRs, _, _ := unstructured.NestedStringSlice(denyRules[1].(map[string]any), "fromCIDR")
		if !slices.Equal(managedCIDRs, []string{"198.51.100.77/32"}) {
			return fmt.Errorf("managed fromCIDR = %v, want [198.51.100.77/32]", managedCIDRs)
		}
		return nil
	})

	if err := k8sClient.Delete(suiteCtx, ban); err != nil {
		t.Fatalf("delete ban: %v", err)
	}
	eventually(t, 15*time.Second, 150*time.Millisecond, "CiliumNetworkPolicy cleaned up after last ban removed", func() error {
		cur := &unstructured.Unstructured{}
		cur.SetGroupVersionKind(cnpGVK)
		if err := k8sClient.Get(suiteCtx, cnpKey, cur); err != nil {
			return err
		}
		denyRules, _, _ := unstructured.NestedSlice(cur.Object, "spec", "ingressDeny")
		if len(denyRules) != 1 {
			return fmt.Errorf("expected only user ingressDeny rule after cleanup, got %+v", denyRules)
		}
		return nil
	})
}

func TestBannedIP_AdminNetworkPolicyEnforcer_AndModeSwitch(t *testing.T) {
	ns := createTestNamespace(t, "bip-anp")

	anpGVK := schema.GroupVersionKind{
		Group:   "policy.networking.k8s.io",
		Version: "v1alpha1",
		Kind:    "AdminNetworkPolicy",
	}

	// Start in NetworkPolicy mode (no targetRef required).
	policy := newBaseBanPolicy(ns, "mode-switch-policy", v1alpha1.EnforcementNetworkPolicy)
	if err := k8sClient.Create(suiteCtx, policy); err != nil {
		t.Fatalf("create BanPolicy: %v", err)
	}
	waitForPolicyReady(t, ns, policy.Name)

	expires := metav1.NewTime(time.Now().Add(5 * time.Minute))
	ban := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{Name: "anp-ban-1", Namespace: ns},
		Spec: v1alpha1.BannedIPSpec{
			IP:         "203.0.113.88",
			PolicyName: policy.Name,
			ExpiresAt:  &expires,
		},
	}
	if err := k8sClient.Create(suiteCtx, ban); err != nil {
		t.Fatalf("create BannedIP: %v", err)
	}

	npKey := types.NamespacedName{Name: enforcer.ManagedNetworkPolicyName(policy), Namespace: ns}
	anpKey := types.NamespacedName{Name: enforcer.ManagedAdminNetworkPolicyName(policy)}

	eventually(t, 15*time.Second, 150*time.Millisecond, "initial NetworkPolicy created", func() error {
		var np networkingv1.NetworkPolicy
		return k8sClient.Get(suiteCtx, npKey, &np)
	})

	// Switch from NetworkPolicy -> AdminNetworkPolicy with priority 25 (still no targetRef).
	var latest v1alpha1.BanPolicy
	if err := k8sClient.Get(suiteCtx, types.NamespacedName{Name: policy.Name, Namespace: ns}, &latest); err != nil {
		t.Fatalf("get BanPolicy: %v", err)
	}
	prio := int32(25)
	latest.Spec.Enforcement.Mode = v1alpha1.EnforcementAdminNetworkPolicy
	latest.Spec.Enforcement.AdminNetworkPolicyPriority = &prio
	if err := k8sClient.Update(suiteCtx, &latest); err != nil {
		t.Fatalf("update BanPolicy to AdminNetworkPolicy: %v", err)
	}

	eventually(t, 15*time.Second, 150*time.Millisecond, "switched to AdminNetworkPolicy and cleaned up NetworkPolicy", func() error {
		var np networkingv1.NetworkPolicy
		if err := k8sClient.Get(suiteCtx, npKey, &np); !apierrors.IsNotFound(err) {
			return fmt.Errorf("expected old NetworkPolicy deleted, got err=%v", err)
		}
		anp := &unstructured.Unstructured{}
		anp.SetGroupVersionKind(anpGVK)
		if err := k8sClient.Get(suiteCtx, anpKey, anp); err != nil {
			return err
		}
		gotPrio, _, _ := unstructured.NestedInt64(anp.Object, "spec", "priority")
		if gotPrio != 25 {
			return fmt.Errorf("priority = %d, want 25", gotPrio)
		}
		ingressRules, _, _ := unstructured.NestedSlice(anp.Object, "spec", "ingress")
		if len(ingressRules) != 1 {
			return fmt.Errorf("expected 1 ingress rule, got %+v", ingressRules)
		}
		fromPeers, _, _ := unstructured.NestedSlice(ingressRules[0].(map[string]any), "from")
		networks, _, _ := unstructured.NestedStringSlice(fromPeers[0].(map[string]any), "networks")
		if !slices.Equal(networks, []string{"203.0.113.88/32"}) {
			return fmt.Errorf("networks = %v, want [203.0.113.88/32]", networks)
		}
		var b v1alpha1.BannedIP
		if err := k8sClient.Get(suiteCtx, types.NamespacedName{Name: ban.Name, Namespace: ns}, &b); err != nil {
			return err
		}
		cond := meta.FindStatusCondition(b.Status.Conditions, "Ready")
		if cond == nil || cond.Message != "Enforced via AdminNetworkPolicy" {
			return fmt.Errorf("unexpected Ready condition: %+v", cond)
		}
		return nil
	})

	// Deleting BanPolicy cleans up the cluster-scoped AdminNetworkPolicy via finalizer.
	if err := k8sClient.Delete(suiteCtx, &latest); err != nil {
		t.Fatalf("delete BanPolicy: %v", err)
	}
	eventually(t, 15*time.Second, 150*time.Millisecond, "cluster-scoped AdminNetworkPolicy deleted on BanPolicy deletion", func() error {
		anp := &unstructured.Unstructured{}
		anp.SetGroupVersionKind(anpGVK)
		if err := k8sClient.Get(suiteCtx, anpKey, anp); !apierrors.IsNotFound(err) {
			return fmt.Errorf("expected AdminNetworkPolicy NotFound, got err=%v", err)
		}
		return nil
	})
}

func waitForPolicyReady(t *testing.T, ns, name string) {
	t.Helper()
	key := types.NamespacedName{Name: name, Namespace: ns}
	eventually(t, 10*time.Second, 50*time.Millisecond, "BanPolicy reconciled and cached", func() error {
		var p v1alpha1.BanPolicy
		if err := k8sClient.Get(suiteCtx, key, &p); err != nil {
			return err
		}
		if p.Status.ObservedGeneration == 0 {
			return fmt.Errorf("BanPolicy %s not yet reconciled", key)
		}
		return nil
	})
}
