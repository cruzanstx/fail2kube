package enforcer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
)

const (
	envoyGatewayAPIVersion = "gateway.envoyproxy.io/v1alpha1"
	envoySecurityPolicy    = "SecurityPolicy"

	ciliumAPIVersion                   = "cilium.io/v2"
	ciliumNetworkPolicyKind            = "CiliumNetworkPolicy"
	ciliumClusterwideNetworkPolicyKind = "CiliumClusterwideNetworkPolicy"
)

// GatewayEnforcer enforces IP bans against optional Gateway API / CNI policy CRDs
// (Envoy Gateway SecurityPolicy, Cilium CiliumNetworkPolicy, and CiliumClusterwideNetworkPolicy)
// using dynamic unstructured.Unstructured objects with zero third-party Go module dependencies.
type GatewayEnforcer struct {
	Client client.Client
}

// ManagedGatewayRuleName returns the deterministic authorization rule name managed inside
// an Envoy Gateway SecurityPolicy for the given BanPolicy.
func ManagedGatewayRuleName(policy *v1alpha1.BanPolicy) string {
	return fmt.Sprintf("fail2kube-%s-%s", policy.Namespace, policy.Name)
}

type gatewayTarget struct {
	gvk           schema.GroupVersionKind
	key           types.NamespacedName
	clusterScoped bool
}

func resolveGatewayTarget(policy *v1alpha1.BanPolicy) (gatewayTarget, bool, error) {
	ref := policy.Spec.Enforcement.TargetRef
	if ref == nil || ref.Name == "" {
		return gatewayTarget{}, false, fmt.Errorf("enforcement.targetRef.name is required for GatewayPolicy mode")
	}

	ns := ref.Namespace
	if ns == "" {
		ns = policy.Namespace
	}

	switch ref.Kind {
	case envoySecurityPolicy:
		if ref.APIVersion != "" && ref.APIVersion != envoyGatewayAPIVersion {
			return gatewayTarget{}, false, fmt.Errorf("unsupported apiVersion %q for %s (expected %q)", ref.APIVersion, ref.Kind, envoyGatewayAPIVersion)
		}
		return gatewayTarget{
			gvk: schema.GroupVersionKind{Group: "gateway.envoyproxy.io", Version: "v1alpha1", Kind: envoySecurityPolicy},
			key: types.NamespacedName{Name: ref.Name, Namespace: ns},
		}, true, nil

	case ciliumNetworkPolicyKind:
		if ref.APIVersion != "" && ref.APIVersion != ciliumAPIVersion {
			return gatewayTarget{}, false, fmt.Errorf("unsupported apiVersion %q for %s (expected %q)", ref.APIVersion, ref.Kind, ciliumAPIVersion)
		}
		return gatewayTarget{
			gvk: schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: ciliumNetworkPolicyKind},
			key: types.NamespacedName{Name: ref.Name, Namespace: ns},
		}, true, nil

	case ciliumClusterwideNetworkPolicyKind:
		if ref.APIVersion != "" && ref.APIVersion != ciliumAPIVersion {
			return gatewayTarget{}, false, fmt.Errorf("unsupported apiVersion %q for %s (expected %q)", ref.APIVersion, ref.Kind, ciliumAPIVersion)
		}
		return gatewayTarget{
			gvk:           schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: ciliumClusterwideNetworkPolicyKind},
			key:           types.NamespacedName{Name: ref.Name},
			clusterScoped: true,
		}, true, nil

	default:
		return gatewayTarget{}, false, fmt.Errorf(
			"unsupported GatewayPolicy targetRef kind %q (supported: %s, %s, %s)",
			ref.Kind, envoySecurityPolicy, ciliumNetworkPolicyKind, ciliumClusterwideNetworkPolicyKind,
		)
	}
}

func (e *GatewayEnforcer) Sync(ctx context.Context, policy *v1alpha1.BanPolicy, bannedCIDRs []string) error {
	if len(bannedCIDRs) == 0 {
		return e.Cleanup(ctx, policy)
	}

	target, _, err := resolveGatewayTarget(policy)
	if err != nil {
		return err
	}

	v4, v6, err := SplitAndSortCIDRs(bannedCIDRs)
	if err != nil {
		return err
	}
	allCIDRs := make([]string, 0, len(v4)+len(v6))
	allCIDRs = append(allCIDRs, v4...)
	allCIDRs = append(allCIDRs, v6...)

	switch target.gvk.Kind {
	case envoySecurityPolicy:
		return e.syncEnvoySecurityPolicy(ctx, policy, target, allCIDRs)
	case ciliumNetworkPolicyKind, ciliumClusterwideNetworkPolicyKind:
		return e.syncCiliumPolicy(ctx, policy, target, allCIDRs)
	default:
		return fmt.Errorf("unsupported GatewayPolicy kind %q", target.gvk.Kind)
	}
}

func (e *GatewayEnforcer) Cleanup(ctx context.Context, policy *v1alpha1.BanPolicy) error {
	ref := policy.Spec.Enforcement.TargetRef
	if ref == nil || ref.Name == "" {
		return nil
	}

	target, supported, err := resolveGatewayTarget(policy)
	if err != nil || !supported {
		// Ignore non-GatewayPolicy targetRefs (e.g. Ingress when switching modes).
		return nil
	}

	switch target.gvk.Kind {
	case envoySecurityPolicy:
		return e.cleanupEnvoySecurityPolicy(ctx, policy, target)
	case ciliumNetworkPolicyKind, ciliumClusterwideNetworkPolicyKind:
		return e.cleanupCiliumPolicy(ctx, policy, target)
	default:
		return nil
	}
}

func (e *GatewayEnforcer) syncEnvoySecurityPolicy(
	ctx context.Context,
	policy *v1alpha1.BanPolicy,
	target gatewayTarget,
	cidrs []string,
) error {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(target.gvk)
	if err := e.Client.Get(ctx, target.key, obj); err != nil {
		return fmt.Errorf("get target SecurityPolicy %s: %w", target.key, err)
	}

	ruleName := ManagedGatewayRuleName(policy)
	cidrsAny := stringsToAnySlice(cidrs)
	desiredRule := map[string]any{
		"name":   ruleName,
		"action": "Deny",
		"principal": map[string]any{
			"clientCIDRs": cidrsAny,
		},
	}

	base := obj.DeepCopy()

	specMap := ensureNestedMap(obj.Object, "spec")
	authMap := ensureNestedMap(specMap, "authorization")

	changed := false
	if existingDefault, ok := authMap["defaultAction"].(string); !ok || existingDefault == "" {
		authMap["defaultAction"] = "Allow"
		changed = true
	}

	rawRules, _ := authMap["rules"].([]any)
	foundIdx := -1
	for i, item := range rawRules {
		if m, ok := item.(map[string]any); ok {
			if name, _ := m["name"].(string); name == ruleName {
				foundIdx = i
				break
			}
		}
	}

	if foundIdx >= 0 {
		if !reflect.DeepEqual(rawRules[foundIdx], desiredRule) {
			rawRules[foundIdx] = desiredRule
			authMap["rules"] = rawRules
			changed = true
		}
	} else {
		updated := make([]any, 0, len(rawRules)+1)
		updated = append(updated, desiredRule)
		updated = append(updated, rawRules...)
		authMap["rules"] = updated
		changed = true
	}

	if !changed {
		return nil
	}
	return e.Client.Patch(ctx, obj, client.MergeFrom(base))
}

func (e *GatewayEnforcer) cleanupEnvoySecurityPolicy(
	ctx context.Context,
	policy *v1alpha1.BanPolicy,
	target gatewayTarget,
) error {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(target.gvk)
	if err := e.Client.Get(ctx, target.key, obj); err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return nil
		}
		return fmt.Errorf("get target SecurityPolicy %s for cleanup: %w", target.key, err)
	}

	specMap, ok := obj.Object["spec"].(map[string]any)
	if !ok {
		return nil
	}
	authMap, ok := specMap["authorization"].(map[string]any)
	if !ok {
		return nil
	}
	rawRules, ok := authMap["rules"].([]any)
	if !ok || len(rawRules) == 0 {
		return nil
	}

	ruleName := ManagedGatewayRuleName(policy)
	remaining := make([]any, 0, len(rawRules))
	removed := false
	for _, item := range rawRules {
		if m, ok := item.(map[string]any); ok {
			if name, _ := m["name"].(string); name == ruleName {
				removed = true
				continue
			}
		}
		remaining = append(remaining, item)
	}
	if !removed {
		return nil
	}

	base := obj.DeepCopy()
	if len(remaining) == 0 {
		delete(authMap, "rules")
	} else {
		authMap["rules"] = remaining
	}
	return e.Client.Patch(ctx, obj, client.MergeFrom(base))
}

func ciliumAnnotationKey(policy *v1alpha1.BanPolicy) string {
	suffix := fmt.Sprintf("cidrs-%s-%s", policy.Namespace, policy.Name)
	if len(suffix) <= 63 {
		return "fail2kube.io/" + suffix
	}
	sum := sha256.Sum256([]byte(policy.Namespace + "/" + policy.Name))
	return "fail2kube.io/cidrs-" + hex.EncodeToString(sum[:8])
}

func isCiliumManagedRule(item any, expectedCIDRs []string) bool {
	if len(expectedCIDRs) == 0 {
		return false
	}
	m, ok := item.(map[string]any)
	if !ok || len(m) != 1 {
		return false
	}
	rawCIDRs, ok := m["fromCIDR"].([]any)
	if !ok || len(rawCIDRs) != len(expectedCIDRs) {
		return false
	}
	for i, v := range rawCIDRs {
		s, ok := v.(string)
		if !ok || s != expectedCIDRs[i] {
			return false
		}
	}
	return true
}

func (e *GatewayEnforcer) syncCiliumPolicy(
	ctx context.Context,
	policy *v1alpha1.BanPolicy,
	target gatewayTarget,
	cidrs []string,
) error {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(target.gvk)
	if err := e.Client.Get(ctx, target.key, obj); err != nil {
		return fmt.Errorf("get target %s %s: %w", target.gvk.Kind, target.key, err)
	}

	annKey := ciliumAnnotationKey(policy)
	desiredCSV := strings.Join(cidrs, ",")
	anns := obj.GetAnnotations()
	var prevCIDRs []string
	if anns != nil && anns[annKey] != "" {
		prevCIDRs = strings.Split(anns[annKey], ",")
	}

	specMap := ensureNestedMap(obj.Object, "spec")
	rawDeny, _ := specMap["ingressDeny"].([]any)

	// Fast-path idempotency check: annotation and managed rule both already match.
	if anns != nil && anns[annKey] == desiredCSV {
		for _, item := range rawDeny {
			if isCiliumManagedRule(item, cidrs) {
				return nil
			}
		}
	}

	base := obj.DeepCopy()

	desiredRule := map[string]any{
		"fromCIDR": stringsToAnySlice(cidrs),
	}

	updated := make([]any, 0, len(rawDeny)+1)
	replaced := false
	for _, item := range rawDeny {
		if !replaced && isCiliumManagedRule(item, prevCIDRs) {
			updated = append(updated, desiredRule)
			replaced = true
			continue
		}
		updated = append(updated, item)
	}
	if !replaced {
		updated = append(updated, desiredRule)
	}

	specMap["ingressDeny"] = updated
	if anns == nil {
		anns = make(map[string]string)
	}
	anns[annKey] = desiredCSV
	obj.SetAnnotations(anns)

	return e.Client.Patch(ctx, obj, client.MergeFrom(base))
}

func (e *GatewayEnforcer) cleanupCiliumPolicy(
	ctx context.Context,
	policy *v1alpha1.BanPolicy,
	target gatewayTarget,
) error {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(target.gvk)
	if err := e.Client.Get(ctx, target.key, obj); err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return nil
		}
		return fmt.Errorf("get target %s %s for cleanup: %w", target.gvk.Kind, target.key, err)
	}

	annKey := ciliumAnnotationKey(policy)
	anns := obj.GetAnnotations()
	if anns == nil {
		return nil
	}
	prevCSV, exists := anns[annKey]
	if !exists {
		return nil
	}

	base := obj.DeepCopy()

	var prevCIDRs []string
	if prevCSV != "" {
		prevCIDRs = strings.Split(prevCSV, ",")
	}

	if specMap, ok := obj.Object["spec"].(map[string]any); ok {
		if rawDeny, ok := specMap["ingressDeny"].([]any); ok && len(rawDeny) > 0 {
			remaining := make([]any, 0, len(rawDeny))
			removed := false
			for _, item := range rawDeny {
				if !removed && isCiliumManagedRule(item, prevCIDRs) {
					removed = true
					continue
				}
				remaining = append(remaining, item)
			}
			if len(remaining) == 0 {
				delete(specMap, "ingressDeny")
			} else {
				specMap["ingressDeny"] = remaining
			}
		}
	}

	delete(anns, annKey)
	obj.SetAnnotations(anns)

	return e.Client.Patch(ctx, obj, client.MergeFrom(base))
}

func ensureNestedMap(parent map[string]any, key string) map[string]any {
	if existing, ok := parent[key].(map[string]any); ok && existing != nil {
		return existing
	}
	m := make(map[string]any)
	parent[key] = m
	return m
}

func stringsToAnySlice(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}
