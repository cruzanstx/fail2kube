package enforcer

import (
	"context"
	"fmt"
	"strings"

	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
)

// IngressEnforcer enforces L7 IP bans using built-in networking.k8s.io/v1 Ingress resources
// by maintaining a comma-separated CIDR denylist annotation (defaulting to
// nginx.ingress.kubernetes.io/denylist-source-range). Zero third-party CRDs required.
type IngressEnforcer struct {
	Client client.Client
}

func ingressTargetKey(policy *v1alpha1.BanPolicy) (types.NamespacedName, error) {
	ref := policy.Spec.Enforcement.TargetRef
	if ref == nil || ref.Name == "" {
		return types.NamespacedName{}, fmt.Errorf("enforcement.targetRef.name is required for IngressPolicy mode")
	}
	if ref.Kind != "" && ref.Kind != "Ingress" {
		return types.NamespacedName{}, fmt.Errorf("IngressPolicy mode requires targetRef.kind=Ingress, got %q", ref.Kind)
	}
	ns := ref.Namespace
	if ns == "" {
		ns = policy.Namespace
	}
	return types.NamespacedName{Name: ref.Name, Namespace: ns}, nil
}

func ingressDenylistAnnotationKey(policy *v1alpha1.BanPolicy) string {
	if policy.Spec.Enforcement.IngressDenylistAnnotation != "" {
		return policy.Spec.Enforcement.IngressDenylistAnnotation
	}
	return v1alpha1.DefaultIngressDenylistAnnotation
}

func (e *IngressEnforcer) Sync(ctx context.Context, policy *v1alpha1.BanPolicy, bannedCIDRs []string) error {
	if len(bannedCIDRs) == 0 {
		return e.Cleanup(ctx, policy)
	}

	key, err := ingressTargetKey(policy)
	if err != nil {
		return err
	}

	v4, v6, err := SplitAndSortCIDRs(bannedCIDRs)
	if err != nil {
		return err
	}
	all := make([]string, 0, len(v4)+len(v6))
	all = append(all, v4...)
	all = append(all, v6...)
	denylistValue := strings.Join(all, ",")

	var ing networkingv1.Ingress
	if err := e.Client.Get(ctx, key, &ing); err != nil {
		return fmt.Errorf("get target Ingress %s: %w", key, err)
	}

	annKey := ingressDenylistAnnotationKey(policy)
	if ing.Annotations != nil && ing.Annotations[annKey] == denylistValue {
		return nil
	}

	base := ing.DeepCopy()
	if ing.Annotations == nil {
		ing.Annotations = make(map[string]string)
	}
	ing.Annotations[annKey] = denylistValue
	return e.Client.Patch(ctx, &ing, client.MergeFrom(base))
}

func (e *IngressEnforcer) Cleanup(ctx context.Context, policy *v1alpha1.BanPolicy) error {
	ref := policy.Spec.Enforcement.TargetRef
	if ref == nil || ref.Name == "" {
		return nil
	}
	if ref.Kind != "" && ref.Kind != "Ingress" {
		return nil
	}

	key, err := ingressTargetKey(policy)
	if err != nil {
		return err
	}

	var ing networkingv1.Ingress
	if err := e.Client.Get(ctx, key, &ing); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("get target Ingress %s for cleanup: %w", key, err)
	}

	annKey := ingressDenylistAnnotationKey(policy)
	if ing.Annotations == nil {
		return nil
	}
	if _, exists := ing.Annotations[annKey]; !exists {
		return nil
	}

	base := ing.DeepCopy()
	delete(ing.Annotations, annKey)
	return e.Client.Patch(ctx, &ing, client.MergeFrom(base))
}
