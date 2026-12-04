package controller

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
	"github.com/cruzanstx/fail2kube/internal/enforcer"
	"github.com/cruzanstx/fail2kube/internal/metrics"
	"github.com/cruzanstx/fail2kube/internal/notifier"
)

const (
	bannedIPFinalizer  = "fail2kube.io/finalizer"
	policyNameIndexKey = ".spec.policyName"
)

// BannedIPReconciler reconciles BannedIP objects by syncing active bans to the
// parent BanPolicy's configured Enforcer and automatically expiring TTL bans.
type BannedIPReconciler struct {
	client.Client
	Scheme    *runtime.Scheme
	Recorder  record.EventRecorder
	Enforcers map[v1alpha1.EnforcementMode]enforcer.Enforcer
	Notifier  *notifier.Dispatcher
}

// +kubebuilder:rbac:groups=fail2kube.io,resources=bannedips,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=fail2kube.io,resources=bannedips/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=fail2kube.io,resources=bannedips/finalizers,verbs=update
// +kubebuilder:rbac:groups=fail2kube.io,resources=banpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.k8s.io,resources=ingresses,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=gateway.envoyproxy.io,resources=securitypolicies,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=cilium.io,resources=ciliumnetworkpolicies;ciliumclusterwidenetworkpolicies,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=policy.networking.k8s.io,resources=adminnetworkpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get

func (r *BannedIPReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	var ban v1alpha1.BannedIP
	if err := r.Get(ctx, req.NamespacedName, &ban); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	var policy v1alpha1.BanPolicy
	policyKey := types.NamespacedName{Name: ban.Spec.PolicyName, Namespace: ban.Namespace}
	policyErr := r.Get(ctx, policyKey, &policy)
	policyMissing := apierrors.IsNotFound(policyErr)
	if policyErr != nil && !policyMissing {
		return ctrl.Result{}, policyErr
	}
	policyDeleting := !policyMissing && !policy.DeletionTimestamp.IsZero()

	if !ban.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(&ban, bannedIPFinalizer) {
			if !policyMissing && !policyDeleting {
				if err := r.syncPolicyEnforcement(ctx, &policy, ban.Name); err != nil {
					return ctrl.Result{}, err
				}
			}
			removed := false
			if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
				var latest v1alpha1.BannedIP
				if err := r.Get(ctx, req.NamespacedName, &latest); err != nil {
					return client.IgnoreNotFound(err)
				}
				if !controllerutil.ContainsFinalizer(&latest, bannedIPFinalizer) {
					return nil
				}
				controllerutil.RemoveFinalizer(&latest, bannedIPFinalizer)
				if err := r.Update(ctx, &latest); err != nil {
					return err
				}
				removed = true
				return nil
			}); err != nil {
				if apierrors.IsConflict(err) {
					return ctrl.Result{Requeue: true}, nil
				}
				return ctrl.Result{}, client.IgnoreNotFound(err)
			}
			if removed && !policyMissing {
				r.notifyBanEvent(&policy, &ban, notifier.EventUnban)
			}
		}
		return ctrl.Result{}, nil
	}

	if policyMissing || policyDeleting {
		logger.Info("BanPolicy missing or terminating; removing BannedIP", "policy", ban.Spec.PolicyName)
		return ctrl.Result{}, client.IgnoreNotFound(r.Delete(ctx, &ban))
	}

	if !controllerutil.ContainsFinalizer(&ban, bannedIPFinalizer) {
		added := false
		if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			var latest v1alpha1.BannedIP
			if err := r.Get(ctx, req.NamespacedName, &latest); err != nil {
				return err
			}
			if !latest.DeletionTimestamp.IsZero() || controllerutil.ContainsFinalizer(&latest, bannedIPFinalizer) {
				return nil
			}
			controllerutil.AddFinalizer(&latest, bannedIPFinalizer)
			if err := r.Update(ctx, &latest); err != nil {
				return err
			}
			added = true
			return nil
		}); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{Requeue: true}, nil
			}
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
		if added {
			if ban.Spec.Source == "" || ban.Spec.Source == v1alpha1.BanSourceManual {
				metrics.BansCreatedTotal.WithLabelValues(ban.Namespace, ban.Spec.PolicyName, v1alpha1.BanSourceManual).Inc()
			}
			r.notifyBanEvent(&policy, &ban, notifier.EventBan)
		}
		return ctrl.Result{Requeue: true}, nil
	}

	// Permanent manual bans omit ExpiresAt (nil) and remain active until manually deleted.
	var remaining time.Duration
	hasExpiry := ban.Spec.ExpiresAt != nil
	if hasExpiry {
		remaining = time.Until(ban.Spec.ExpiresAt.Time)
		if remaining <= 0 {
			logger.Info("Ban expired; deleting BannedIP", "ip", ban.Spec.IP)
			metrics.BansExpiredTotal.WithLabelValues(ban.Namespace, ban.Spec.PolicyName).Inc()
			r.emitEventf(&ban, corev1.EventTypeNormal, "BanExpired", "Ban expired for %s", ban.Spec.IP)
			return ctrl.Result{}, client.IgnoreNotFound(r.Delete(ctx, &ban))
		}
	}

	if err := r.syncPolicyEnforcement(ctx, &policy, ""); err != nil {
		_ = retry.RetryOnConflict(retry.DefaultRetry, func() error {
			var latest v1alpha1.BannedIP
			if getErr := r.Get(ctx, req.NamespacedName, &latest); getErr != nil {
				return client.IgnoreNotFound(getErr)
			}
			r.setCondition(&latest, false, "SyncFailed", err.Error())
			return r.Status().Update(ctx, &latest)
		})
		return ctrl.Result{}, err
	}

	isDryRun := policy.Spec.Enforcement.Mode == v1alpha1.EnforcementDryRun
	if isDryRun {
		if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			var latest v1alpha1.BannedIP
			if err := r.Get(ctx, req.NamespacedName, &latest); err != nil {
				return err
			}
			readyCond := meta.FindStatusCondition(latest.Status.Conditions, "Ready")
			if !latest.Status.Enforced && readyCond != nil && readyCond.Reason == "DryRun" && readyCond.ObservedGeneration == latest.Generation {
				return nil
			}
			latest.Status.Enforced = false
			latest.Status.EnforcedAt = nil
			r.setCondition(&latest, true, "DryRun", "Policy is in DryRun mode; no traffic blocked")
			return r.Status().Update(ctx, &latest)
		}); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{Requeue: true}, nil
			}
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
	} else {
		expectedMsg := fmt.Sprintf("Enforced via %s", policy.Spec.Enforcement.Mode)
		wasEnforced := false
		updated := false
		if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			var latest v1alpha1.BannedIP
			if err := r.Get(ctx, req.NamespacedName, &latest); err != nil {
				return err
			}
			readyCond := meta.FindStatusCondition(latest.Status.Conditions, "Ready")
			if latest.Status.Enforced && readyCond != nil && readyCond.Reason == "Enforced" && readyCond.Message == expectedMsg && readyCond.ObservedGeneration == latest.Generation {
				return nil
			}
			wasEnforced = latest.Status.Enforced
			now := metav1.Now()
			latest.Status.Enforced = true
			if latest.Status.EnforcedAt == nil {
				latest.Status.EnforcedAt = &now
			}
			r.setCondition(&latest, true, "Enforced", expectedMsg)
			if err := r.Status().Update(ctx, &latest); err != nil {
				return err
			}
			updated = true
			return nil
		}); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{Requeue: true}, nil
			}
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
		if updated && !wasEnforced {
			r.emitEventf(&ban, corev1.EventTypeNormal, "BanApplied", "Enforced ban for %s via %s", ban.Spec.IP, policy.Spec.Enforcement.Mode)
		}
	}

	if hasExpiry {
		return ctrl.Result{RequeueAfter: remaining}, nil
	}
	return ctrl.Result{}, nil
}

func (r *BannedIPReconciler) syncPolicyEnforcement(ctx context.Context, policy *v1alpha1.BanPolicy, excludeName string) error {
	if !policy.DeletionTimestamp.IsZero() {
		return nil
	}
	if policy.Spec.Enforcement.Mode == v1alpha1.EnforcementDryRun {
		// Clean up any enforcement artifacts left over if the policy switched to DryRun.
		for _, enf := range r.Enforcers {
			if err := enf.Cleanup(ctx, policy); err != nil {
				return err
			}
		}
		return nil
	}

	enf, ok := r.Enforcers[policy.Spec.Enforcement.Mode]
	if !ok {
		return fmt.Errorf("no enforcer registered for mode %q", policy.Spec.Enforcement.Mode)
	}

	// Clean up artifacts from any non-active enforcer modes when switching modes.
	for mode, otherEnf := range r.Enforcers {
		if mode == policy.Spec.Enforcement.Mode {
			continue
		}
		if err := otherEnf.Cleanup(ctx, policy); err != nil {
			return err
		}
	}

	var list v1alpha1.BannedIPList
	if err := r.List(ctx, &list,
		client.InNamespace(policy.Namespace),
		client.MatchingFields{policyNameIndexKey: policy.Name},
	); err != nil {
		return err
	}

	now := time.Now()
	activeIPs := make([]string, 0, len(list.Items))
	for _, item := range list.Items {
		if item.Name == excludeName || !item.DeletionTimestamp.IsZero() {
			continue
		}
		if item.Spec.ExpiresAt != nil && !item.Spec.ExpiresAt.Time.After(now) {
			continue
		}
		activeIPs = append(activeIPs, item.Spec.IP)
	}

	return enf.Sync(ctx, policy, activeIPs)
}

func (r *BannedIPReconciler) setCondition(ban *v1alpha1.BannedIP, ready bool, reason, message string) {
	status := metav1.ConditionFalse
	if ready {
		status = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&ban.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             status,
		ObservedGeneration: ban.Generation,
		Reason:             reason,
		Message:            message,
	})
}

func (r *BannedIPReconciler) emitEventf(obj runtime.Object, eventtype, reason, messageFmt string, args ...any) {
	if r.Recorder != nil {
		r.Recorder.Eventf(obj, eventtype, reason, messageFmt, args...)
	}
}

func (r *BannedIPReconciler) notifyBanEvent(policy *v1alpha1.BanPolicy, ban *v1alpha1.BannedIP, eventType notifier.EventType) {
	if r.Notifier == nil || policy == nil || ban == nil || len(policy.Spec.Notifications) == 0 {
		return
	}
	source := ban.Spec.Source
	if source == "" {
		source = v1alpha1.BanSourceManual
	}
	var expiresAt *time.Time
	if ban.Spec.ExpiresAt != nil {
		t := ban.Spec.ExpiresAt.Time
		expiresAt = &t
	}
	r.Notifier.Notify(notifier.Event{
		Type:         eventType,
		Timestamp:    time.Now().UTC(),
		Namespace:    ban.Namespace,
		PolicyName:   ban.Spec.PolicyName,
		IP:           ban.Spec.IP,
		Source:       source,
		Reason:       ban.Spec.Reason,
		OffenseCount: ban.Spec.OffenseCount,
		ExpiresAt:    expiresAt,
		Mode:         string(policy.Spec.Enforcement.Mode),
		Country:      ban.Spec.Country,
	}, notificationSpecsToTargets(policy.Spec.Notifications))
}

func notificationSpecsToTargets(specs []v1alpha1.NotificationSpec) []notifier.TargetConfig {
	if len(specs) == 0 {
		return nil
	}
	targets := make([]notifier.TargetConfig, 0, len(specs))
	for _, s := range specs {
		tc := notifier.TargetConfig{
			Name:     s.Name,
			Provider: notifier.ProviderType(s.Provider),
			URL:      s.URL,
			Headers:  s.Headers,
			Timeout:  s.Timeout.Duration,
		}
		if s.SecretRef != nil {
			tc.SecretRef = &notifier.SecretRef{
				Namespace: s.SecretRef.Namespace,
				Name:      s.SecretRef.Name,
				URLKey:    s.SecretRef.URLKey,
				TokenKey:  s.SecretRef.TokenKey,
				UserKey:   s.SecretRef.UserKey,
			}
		}
		if len(s.Events) > 0 {
			tc.Events = make([]notifier.EventType, 0, len(s.Events))
			for _, ev := range s.Events {
				tc.Events = append(tc.Events, notifier.EventType(ev))
			}
		}
		targets = append(targets, tc)
	}
	return targets
}

func (r *BannedIPReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.GetFieldIndexer().IndexField(
		context.Background(),
		&v1alpha1.BannedIP{},
		policyNameIndexKey,
		func(rawObj client.Object) []string {
			ban := rawObj.(*v1alpha1.BannedIP)
			if ban.Spec.PolicyName == "" {
				return nil
			}
			return []string{ban.Spec.PolicyName}
		},
	); err != nil {
		return err
	}

	mapPolicyToBannedIPs := func(ctx context.Context, obj client.Object) []reconcile.Request {
		var list v1alpha1.BannedIPList
		if err := r.List(ctx, &list,
			client.InNamespace(obj.GetNamespace()),
			client.MatchingFields{policyNameIndexKey: obj.GetName()},
		); err != nil {
			return nil
		}
		reqs := make([]reconcile.Request, 0, len(list.Items))
		for _, item := range list.Items {
			reqs = append(reqs, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: item.Name, Namespace: item.Namespace},
			})
		}
		return reqs
	}

	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.BannedIP{}).
		Watches(
			&v1alpha1.BanPolicy{},
			handler.EnqueueRequestsFromMapFunc(mapPolicyToBannedIPs),
			builder.WithPredicates(predicate.GenerationChangedPredicate{}),
		).
		Complete(r)
}
