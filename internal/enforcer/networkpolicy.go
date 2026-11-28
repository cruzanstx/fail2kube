package enforcer

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
)

// NetworkPolicyEnforcer enforces IP bans using built-in networking.k8s.io/v1 NetworkPolicies
// with inverted ipBlock.except rules for IPv4 (0.0.0.0/0) and IPv6 (::/0).
type NetworkPolicyEnforcer struct {
	Client client.Client
	Scheme *runtime.Scheme
}

// ManagedNetworkPolicyName returns the deterministic NetworkPolicy name managed for a BanPolicy.
func ManagedNetworkPolicyName(policy *v1alpha1.BanPolicy) string {
	return fmt.Sprintf("fail2kube-%s", policy.Name)
}

func (e *NetworkPolicyEnforcer) Sync(ctx context.Context, policy *v1alpha1.BanPolicy, bannedCIDRs []string) error {
	if len(bannedCIDRs) == 0 {
		return e.Cleanup(ctx, policy)
	}

	v4Except, v6Except, err := SplitAndSortCIDRs(bannedCIDRs)
	if err != nil {
		return err
	}

	podSelector := targetPodSelector(policy)

	var peers []networkingv1.NetworkPolicyPeer
	if len(v4Except) > 0 {
		peers = append(peers, networkingv1.NetworkPolicyPeer{
			IPBlock: &networkingv1.IPBlock{
				CIDR:   "0.0.0.0/0",
				Except: v4Except,
			},
		})
	}
	if len(v6Except) > 0 {
		peers = append(peers, networkingv1.NetworkPolicyPeer{
			IPBlock: &networkingv1.IPBlock{
				CIDR:   "::/0",
				Except: v6Except,
			},
		})
	}

	np := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      ManagedNetworkPolicyName(policy),
			Namespace: policy.Namespace,
		},
	}

	_, err = controllerutil.CreateOrUpdate(ctx, e.Client, np, func() error {
		if np.Labels == nil {
			np.Labels = map[string]string{}
		}
		np.Labels["app.kubernetes.io/managed-by"] = "fail2kube"
		np.Labels["fail2kube.io/policy"] = policy.Name

		np.Spec = networkingv1.NetworkPolicySpec{
			PodSelector: podSelector,
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{From: peers},
			},
		}

		if e.Scheme != nil {
			return controllerutil.SetControllerReference(policy, np, e.Scheme)
		}
		return nil
	})
	return err
}

func (e *NetworkPolicyEnforcer) Cleanup(ctx context.Context, policy *v1alpha1.BanPolicy) error {
	np := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      ManagedNetworkPolicyName(policy),
			Namespace: policy.Namespace,
		},
	}
	if err := e.Client.Delete(ctx, np); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return nil
}

// DetectNetworkPolicyConflicts inspects all other networking.k8s.io/v1 NetworkPolicies in
// policy.Namespace and returns the sorted names of policies whose podSelector can overlap
// the BanPolicy's target pods and whose ingress rules allow 0.0.0.0/0, ::/0, or unrestricted
// sources (from: []), which would silently override ipBlock.except due to NetworkPolicy's
// additive union semantics.
func DetectNetworkPolicyConflicts(ctx context.Context, c client.Client, policy *v1alpha1.BanPolicy) ([]string, error) {
	var npList networkingv1.NetworkPolicyList
	if err := c.List(ctx, &npList, client.InNamespace(policy.Namespace)); err != nil {
		return nil, err
	}

	managedName := ManagedNetworkPolicyName(policy)
	targetSelSpec := targetPodSelector(policy)
	targetSel, err := metav1.LabelSelectorAsSelector(&targetSelSpec)
	if err != nil {
		return nil, err
	}

	// Best-effort list of pods in the namespace to detect overlap when two policies use
	// distinct label keys that happen to coexist on real pods.
	var pods []corev1.Pod
	var podList corev1.PodList
	if err := c.List(ctx, &podList, client.InNamespace(policy.Namespace)); err == nil {
		pods = podList.Items
	}

	var conflicts []string
	for i := range npList.Items {
		np := &npList.Items[i]
		if np.Name == managedName || !np.DeletionTimestamp.IsZero() {
			continue
		}
		if !appliesToIngress(np) || !hasBroadIngressAllow(np) {
			continue
		}
		if podSelectorsCanOverlap(targetSelSpec, targetSel, np.Spec.PodSelector, pods) {
			conflicts = append(conflicts, np.Name)
		}
	}

	slices.Sort(conflicts)
	return conflicts, nil
}

func targetPodSelector(policy *v1alpha1.BanPolicy) metav1.LabelSelector {
	if policy.Spec.Enforcement.TargetPodSelector != nil {
		return *policy.Spec.Enforcement.TargetPodSelector
	}
	return policy.Spec.Selector
}

func appliesToIngress(np *networkingv1.NetworkPolicy) bool {
	if len(np.Spec.PolicyTypes) == 0 {
		// Per Kubernetes API semantics, if policyTypes is omitted, Ingress is always assumed.
		return true
	}
	return slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeIngress)
}

func hasBroadIngressAllow(np *networkingv1.NetworkPolicy) bool {
	// An empty Ingress slice means default-deny all ingress (does not override except).
	if len(np.Spec.Ingress) == 0 {
		return false
	}
	for _, rule := range np.Spec.Ingress {
		// Omitting or leaving `from` empty allows traffic from ALL sources.
		if len(rule.From) == 0 {
			return true
		}
		for _, peer := range rule.From {
			// An empty peer object matches all sources.
			if peer.IPBlock == nil && peer.PodSelector == nil && peer.NamespaceSelector == nil {
				return true
			}
			if peer.IPBlock != nil {
				if p, err := netip.ParsePrefix(peer.IPBlock.CIDR); err == nil && p.Bits() == 0 {
					return true
				}
			}
		}
	}
	return false
}

func isEmptyLabelSelector(sel metav1.LabelSelector) bool {
	return len(sel.MatchLabels) == 0 && len(sel.MatchExpressions) == 0
}

func podSelectorsCanOverlap(
	targetSpec metav1.LabelSelector,
	targetSel labels.Selector,
	otherSpec metav1.LabelSelector,
	pods []corev1.Pod,
) bool {
	if isEmptyLabelSelector(targetSpec) || isEmptyLabelSelector(otherSpec) {
		return true
	}
	otherSel, err := metav1.LabelSelectorAsSelector(&otherSpec)
	if err != nil {
		return false
	}

	// Check real pods in the namespace first.
	for i := range pods {
		podLabels := labels.Set(pods[i].Labels)
		if targetSel.Matches(podLabels) && otherSel.Matches(podLabels) {
			return true
		}
	}

	// Direct match against each other's MatchLabels.
	if len(otherSpec.MatchLabels) > 0 && targetSel.Matches(labels.Set(otherSpec.MatchLabels)) {
		return true
	}
	if len(targetSpec.MatchLabels) > 0 && otherSel.Matches(labels.Set(targetSpec.MatchLabels)) {
		return true
	}

	// If both selectors reference at least one common key, check whether a merged label
	// set satisfies both selectors (e.g. {app: web, tier: fe} vs {app: web, env: prod}).
	if sharesAnyKey(targetSpec, otherSpec) {
		merged := buildWitnessLabels(targetSpec, otherSpec)
		if merged != nil && targetSel.Matches(merged) && otherSel.Matches(merged) {
			return true
		}
	}

	return false
}

func selectorKeys(sel metav1.LabelSelector) map[string]struct{} {
	keys := make(map[string]struct{}, len(sel.MatchLabels)+len(sel.MatchExpressions))
	for k := range sel.MatchLabels {
		keys[k] = struct{}{}
	}
	for _, expr := range sel.MatchExpressions {
		keys[expr.Key] = struct{}{}
	}
	return keys
}

func sharesAnyKey(a, b metav1.LabelSelector) bool {
	keysA := selectorKeys(a)
	for k := range selectorKeys(b) {
		if _, ok := keysA[k]; ok {
			return true
		}
	}
	return false
}

func buildWitnessLabels(a, b metav1.LabelSelector) labels.Set {
	merged := make(labels.Set)
	for k, v := range a.MatchLabels {
		merged[k] = v
	}
	for k, v := range b.MatchLabels {
		if existing, ok := merged[k]; ok && existing != v {
			return nil
		}
		merged[k] = v
	}
	// Populate witness values for In/Exists expressions where a key isn't already set.
	for _, expr := range append(append([]metav1.LabelSelectorRequirement{}, a.MatchExpressions...), b.MatchExpressions...) {
		if _, ok := merged[expr.Key]; ok {
			continue
		}
		switch expr.Operator {
		case metav1.LabelSelectorOpIn:
			// Prefer a value that also appears in the other selector's In list if any.
			if val, ok := findCommonInValue(expr.Key, a, b); ok {
				merged[expr.Key] = val
			} else if len(expr.Values) > 0 {
				merged[expr.Key] = expr.Values[0]
			}
		case metav1.LabelSelectorOpExists:
			merged[expr.Key] = "witness"
		}
	}
	return merged
}

func findCommonInValue(key string, a, b metav1.LabelSelector) (string, bool) {
	var valsA, valsB []string
	for _, e := range a.MatchExpressions {
		if e.Key == key && e.Operator == metav1.LabelSelectorOpIn {
			valsA = e.Values
		}
	}
	for _, e := range b.MatchExpressions {
		if e.Key == key && e.Operator == metav1.LabelSelectorOpIn {
			valsB = e.Values
		}
	}
	if len(valsA) == 0 || len(valsB) == 0 {
		return "", false
	}
	for _, va := range valsA {
		if slices.Contains(valsB, va) {
			return va, true
		}
	}
	return "", false
}
