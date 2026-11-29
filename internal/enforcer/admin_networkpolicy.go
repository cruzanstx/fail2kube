package enforcer

import (
	"context"
	"fmt"
	"reflect"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
)

const (
	adminNetworkPolicyGroup   = "policy.networking.k8s.io"
	adminNetworkPolicyVersion = "v1alpha1"
	adminNetworkPolicyKind    = "AdminNetworkPolicy"
	adminNetworkPolicyRule    = "fail2kube-deny-banned-ips"
)

var adminNetworkPolicyGVK = schema.GroupVersionKind{
	Group:   adminNetworkPolicyGroup,
	Version: adminNetworkPolicyVersion,
	Kind:    adminNetworkPolicyKind,
}

// AdminNetworkPolicyEnforcer enforces IP bans using cluster-scoped Kubernetes
// policy.networking.k8s.io/v1alpha1 AdminNetworkPolicy resources with explicit Deny rules,
// implemented via unstructured.Unstructured with zero third-party Go module dependencies.
type AdminNetworkPolicyEnforcer struct {
	Client client.Client
}

// ManagedAdminNetworkPolicyName returns the deterministic cluster-scoped AdminNetworkPolicy
// name managed for a given BanPolicy.
func ManagedAdminNetworkPolicyName(policy *v1alpha1.BanPolicy) string {
	return fmt.Sprintf("fail2kube-%s-%s", policy.Namespace, policy.Name)
}

func (e *AdminNetworkPolicyEnforcer) Sync(ctx context.Context, policy *v1alpha1.BanPolicy, bannedCIDRs []string) error {
	if len(bannedCIDRs) == 0 {
		return e.Cleanup(ctx, policy)
	}

	v4, v6, err := SplitAndSortCIDRs(bannedCIDRs)
	if err != nil {
		return err
	}
	allCIDRs := make([]string, 0, len(v4)+len(v6))
	allCIDRs = append(allCIDRs, v4...)
	allCIDRs = append(allCIDRs, v6...)

	priority := v1alpha1.DefaultAdminNetworkPolicyPriority
	if policy.Spec.Enforcement.AdminNetworkPolicyPriority != nil {
		priority = *policy.Spec.Enforcement.AdminNetworkPolicyPriority
	}

	desiredLabels := map[string]string{
		"app.kubernetes.io/managed-by": "fail2kube",
		"fail2kube.io/policy":          policy.Name,
		"fail2kube.io/namespace":       policy.Namespace,
	}

	desiredSpec := map[string]any{
		"priority": int64(priority),
		"subject": map[string]any{
			"pods": map[string]any{
				"namespaceSelector": map[string]any{
					"matchLabels": map[string]any{
						"kubernetes.io/metadata.name": policy.Namespace,
					},
				},
				"podSelector": labelSelectorToUnstructured(targetPodSelector(policy)),
			},
		},
		"ingress": []any{
			map[string]any{
				"name":   adminNetworkPolicyRule,
				"action": "Deny",
				"from": []any{
					map[string]any{
						"networks": stringsToAnySlice(allCIDRs),
					},
				},
			},
		},
	}

	name := ManagedAdminNetworkPolicyName(policy)
	existing := &unstructured.Unstructured{}
	existing.SetGroupVersionKind(adminNetworkPolicyGVK)
	err = e.Client.Get(ctx, types.NamespacedName{Name: name}, existing)
	if apierrors.IsNotFound(err) {
		obj := &unstructured.Unstructured{}
		obj.SetGroupVersionKind(adminNetworkPolicyGVK)
		obj.SetName(name)
		obj.SetLabels(desiredLabels)
		obj.Object["spec"] = desiredSpec
		return e.Client.Create(ctx, obj)
	}
	if err != nil {
		return fmt.Errorf("get AdminNetworkPolicy %s: %w", name, err)
	}

	labelsMatch := true
	existingLabels := existing.GetLabels()
	for k, v := range desiredLabels {
		if existingLabels[k] != v {
			labelsMatch = false
			break
		}
	}
	if labelsMatch && reflect.DeepEqual(existing.Object["spec"], desiredSpec) {
		return nil
	}

	if existingLabels == nil {
		existingLabels = make(map[string]string, len(desiredLabels))
	}
	for k, v := range desiredLabels {
		existingLabels[k] = v
	}
	existing.SetLabels(existingLabels)
	existing.Object["spec"] = desiredSpec
	return e.Client.Update(ctx, existing)
}

func (e *AdminNetworkPolicyEnforcer) Cleanup(ctx context.Context, policy *v1alpha1.BanPolicy) error {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(adminNetworkPolicyGVK)
	obj.SetName(ManagedAdminNetworkPolicyName(policy))
	if err := e.Client.Delete(ctx, obj); err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return nil
		}
		return err
	}
	return nil
}

func labelSelectorToUnstructured(sel metav1.LabelSelector) map[string]any {
	out := make(map[string]any)
	if len(sel.MatchLabels) > 0 {
		ml := make(map[string]any, len(sel.MatchLabels))
		for k, v := range sel.MatchLabels {
			ml[k] = v
		}
		out["matchLabels"] = ml
	}
	if len(sel.MatchExpressions) > 0 {
		exprs := make([]any, 0, len(sel.MatchExpressions))
		for _, expr := range sel.MatchExpressions {
			entry := map[string]any{
				"key":      expr.Key,
				"operator": string(expr.Operator),
			}
			if len(expr.Values) > 0 {
				entry["values"] = stringsToAnySlice(expr.Values)
			}
			exprs = append(exprs, entry)
		}
		out["matchExpressions"] = exprs
	}
	return out
}
