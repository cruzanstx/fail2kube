package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
	"github.com/cruzanstx/fail2kube/internal/detector"
	"github.com/cruzanstx/fail2kube/internal/enforcer"
	"github.com/cruzanstx/fail2kube/internal/metrics"
)

const banPolicyFinalizer = "fail2kube.io/policy-finalizer"

type policySession struct {
	generation int64
	tailer     *detector.PodTailer
	pods       map[string]context.CancelFunc
}

// BanPolicyReconciler manages pod log tailers, NetworkPolicy conflict detection,
// enforcer cleanup, and status reporting for BanPolicy jails.
type BanPolicyReconciler struct {
	client.Client
	Scheme     *runtime.Scheme
	KubeClient kubernetes.Interface
	Recorder   record.EventRecorder
	Enforcers  map[v1alpha1.EnforcementMode]enforcer.Enforcer

	// RootCtx is the manager's lifecycle context so tailer goroutines stop on shutdown.
	RootCtx context.Context

	mu       sync.Mutex
	sessions map[types.NamespacedName]*policySession
}

// +kubebuilder:rbac:groups=fail2kube.io,resources=banpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=fail2kube.io,resources=banpolicies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=fail2kube.io,resources=banpolicies/finalizers,verbs=update
// +kubebuilder:rbac:groups=fail2kube.io,resources=bannedips,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=pods/log,verbs=get
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.k8s.io,resources=ingresses,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=gateway.envoyproxy.io,resources=securitypolicies,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=cilium.io,resources=ciliumnetworkpolicies;ciliumclusterwidenetworkpolicies,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=policy.networking.k8s.io,resources=adminnetworkpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=coordination.k8s.io,resources=leases,verbs=get;list;watch;create;update;patch;delete

func (r *BanPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	var policy v1alpha1.BanPolicy
	if err := r.Get(ctx, req.NamespacedName, &policy); err != nil {
		if client.IgnoreNotFound(err) == nil {
			r.stopSession(req.NamespacedName)
			r.deletePolicyMetrics(req.Namespace, req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if !policy.DeletionTimestamp.IsZero() {
		r.stopSession(req.NamespacedName)

		// Drain all BannedIPs owned by this policy before running enforcer cleanup so
		// an in-flight BannedIPReconciler cannot re-create cluster-scoped or external
		// enforcement resources after cleanup finishes.
		var remainingBans v1alpha1.BannedIPList
		if err := r.List(ctx, &remainingBans,
			client.InNamespace(policy.Namespace),
			client.MatchingFields{policyNameIndexKey: policy.Name},
		); err != nil {
			return ctrl.Result{}, err
		}
		if len(remainingBans.Items) > 0 {
			for i := range remainingBans.Items {
				item := &remainingBans.Items[i]
				if item.DeletionTimestamp.IsZero() {
					if err := r.Delete(ctx, item); err != nil && client.IgnoreNotFound(err) != nil {
						return ctrl.Result{}, err
					}
				}
			}
			return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
		}

		if err := r.cleanupAllEnforcers(ctx, &policy); err != nil {
			return ctrl.Result{}, err
		}
		r.deletePolicyMetrics(policy.Namespace, policy.Name)
		if controllerutil.ContainsFinalizer(&policy, banPolicyFinalizer) {
			if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
				var latest v1alpha1.BanPolicy
				if err := r.Get(ctx, req.NamespacedName, &latest); err != nil {
					return client.IgnoreNotFound(err)
				}
				if !controllerutil.ContainsFinalizer(&latest, banPolicyFinalizer) {
					return nil
				}
				controllerutil.RemoveFinalizer(&latest, banPolicyFinalizer)
				return r.Update(ctx, &latest)
			}); err != nil {
				if apierrors.IsConflict(err) {
					return ctrl.Result{Requeue: true}, nil
				}
				return ctrl.Result{}, client.IgnoreNotFound(err)
			}
		}
		return ctrl.Result{}, nil
	}

	if !controllerutil.ContainsFinalizer(&policy, banPolicyFinalizer) {
		if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			var latest v1alpha1.BanPolicy
			if err := r.Get(ctx, req.NamespacedName, &latest); err != nil {
				return err
			}
			if !latest.DeletionTimestamp.IsZero() || controllerutil.ContainsFinalizer(&latest, banPolicyFinalizer) {
				return nil
			}
			controllerutil.AddFinalizer(&latest, banPolicyFinalizer)
			return r.Update(ctx, &latest)
		}); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{Requeue: true}, nil
			}
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
		return ctrl.Result{Requeue: true}, nil
	}

	// Clean up artifacts from any enforcers that are not the active enforcement mode
	// (including cleaning up everything when switched to DryRun).
	if err := r.cleanupInactiveEnforcers(ctx, &policy); err != nil {
		return ctrl.Result{}, err
	}

	selector, err := metav1.LabelSelectorAsSelector(&policy.Spec.Selector)
	if err != nil {
		r.stopSession(req.NamespacedName)
		r.markInvalid(ctx, &policy, "InvalidSelector", err.Error())
		return ctrl.Result{}, nil
	}

	sess, err := r.ensureSession(req.NamespacedName, &policy)
	if err != nil {
		r.stopSession(req.NamespacedName)
		r.markInvalid(ctx, &policy, "InvalidDetectionConfig", err.Error())
		return ctrl.Result{}, nil
	}

	var podList corev1.PodList
	if err := r.List(ctx, &podList,
		client.InNamespace(policy.Namespace),
		client.MatchingLabelsSelector{Selector: selector},
	); err != nil {
		return ctrl.Result{}, err
	}

	desired := make(map[string]struct{}, len(podList.Items))
	for _, pod := range podList.Items {
		if pod.Status.Phase == corev1.PodRunning && pod.DeletionTimestamp.IsZero() {
			desired[pod.Name] = struct{}{}
		}
	}

	r.mu.Lock()
	for podName, cancel := range sess.pods {
		if _, keep := desired[podName]; !keep {
			logger.Info("Stopping log tailer for pod", "pod", podName)
			cancel()
			delete(sess.pods, podName)
		}
	}
	baseCtx := r.RootCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	for podName := range desired {
		if _, running := sess.pods[podName]; !running {
			podCtx, cancel := context.WithCancel(baseCtx)
			sess.pods[podName] = cancel
			if r.KubeClient != nil {
				logger.Info("Starting log tailer for pod", "pod", podName)
				go sess.tailer.Run(podCtx, podName)
			}
		}
	}
	watchedCount := int32(len(sess.pods))
	r.mu.Unlock()

	var banList v1alpha1.BannedIPList
	if err := r.List(ctx, &banList,
		client.InNamespace(policy.Namespace),
		client.MatchingFields{policyNameIndexKey: policy.Name},
	); err != nil {
		return ctrl.Result{}, err
	}
	var activeBans int32
	for _, item := range banList.Items {
		if item.DeletionTimestamp.IsZero() {
			activeBans++
		}
	}

	// Detect conflicting NetworkPolicies when enforcing via NetworkPolicy mode.
	prevConflicts := policy.Status.ConflictingPolicies
	var desiredConflicts []string
	var conflictCond metav1.Condition
	if policy.Spec.Enforcement.Mode == v1alpha1.EnforcementNetworkPolicy {
		conflicts, err := enforcer.DetectNetworkPolicyConflicts(ctx, r.Client, &policy)
		if err != nil {
			return ctrl.Result{}, err
		}
		metrics.NetworkPolicyConflicts.WithLabelValues(policy.Namespace, policy.Name).Set(float64(len(conflicts)))

		if len(conflicts) > 0 {
			desiredConflicts = conflicts
			msg := fmt.Sprintf("Overlapping allow-all NetworkPolicies may override bans: %s", strings.Join(conflicts, ", "))
			conflictCond = metav1.Condition{
				Type:               "NetworkPolicyConflict",
				Status:             metav1.ConditionTrue,
				ObservedGeneration: policy.Generation,
				Reason:             "ConflictingNetworkPolicies",
				Message:            msg,
			}
			if !slices.Equal(prevConflicts, conflicts) {
				r.emitEventf(&policy, corev1.EventTypeWarning, "NetworkPolicyConflict", "%s", msg)
			}
		} else {
			conflictCond = metav1.Condition{
				Type:               "NetworkPolicyConflict",
				Status:             metav1.ConditionFalse,
				ObservedGeneration: policy.Generation,
				Reason:             "NoConflicts",
				Message:            "No conflicting NetworkPolicies detected",
			}
		}
	} else {
		metrics.NetworkPolicyConflicts.WithLabelValues(policy.Namespace, policy.Name).Set(0)
		conflictCond = metav1.Condition{
			Type:               "NetworkPolicyConflict",
			Status:             metav1.ConditionFalse,
			ObservedGeneration: policy.Generation,
			Reason:             "NotApplicable",
			Message:            fmt.Sprintf("Conflict detection applies only to NetworkPolicy mode (current mode: %s)", policy.Spec.Enforcement.Mode),
		}
	}

	metrics.WatchedPods.WithLabelValues(policy.Namespace, policy.Name).Set(float64(watchedCount))
	metrics.ActiveBans.WithLabelValues(policy.Namespace, policy.Name).Set(float64(activeBans))

	readyCond := metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionTrue,
		ObservedGeneration: policy.Generation,
		Reason:             "Watching",
		Message:            fmt.Sprintf("Watching %d pod(s)", watchedCount),
	}

	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var latest v1alpha1.BanPolicy
		if err := r.Get(ctx, req.NamespacedName, &latest); err != nil {
			return err
		}
		if latest.Generation != policy.Generation {
			return nil
		}
		before := latest.Status.DeepCopy()
		latest.Status.ConflictingPolicies = desiredConflicts
		latest.Status.ObservedGeneration = latest.Generation
		latest.Status.WatchedPods = watchedCount
		latest.Status.ActiveBans = activeBans
		meta.SetStatusCondition(&latest.Status.Conditions, conflictCond)
		meta.SetStatusCondition(&latest.Status.Conditions, readyCond)
		if apiequality.Semantic.DeepEqual(before, &latest.Status) {
			return nil
		}
		return r.Status().Update(ctx, &latest)
	}); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{Requeue: true}, nil
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	return ctrl.Result{}, nil
}

func (r *BanPolicyReconciler) ensureSession(key types.NamespacedName, policy *v1alpha1.BanPolicy) (*policySession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.sessions == nil {
		r.sessions = make(map[types.NamespacedName]*policySession)
	}

	if existing, ok := r.sessions[key]; ok && existing.generation == policy.Generation {
		return existing, nil
	} else if ok {
		for _, cancel := range existing.pods {
			cancel()
		}
	}

	extractor, err := detector.NewExtractorFromSpec(policy.Spec.Detection)
	if err != nil {
		return nil, fmt.Errorf("compile detection spec: %w", err)
	}

	maxRetry := int(policy.Spec.Threshold.MaxRetry)
	if maxRetry <= 0 {
		maxRetry = 5
	}
	window, err := detector.NewSlidingWindow(
		maxRetry,
		policy.Spec.Threshold.FindTime.Duration,
		policy.Spec.Allowlist,
	)
	if err != nil {
		return nil, fmt.Errorf("init sliding window: %w", err)
	}

	sess := &policySession{
		generation: policy.Generation,
		tailer: &detector.PodTailer{
			KubeClient: r.KubeClient,
			Client:     r.Client,
			Policy:     policy.DeepCopy(),
			Extractor:  extractor,
			Window:     window,
			Recorder:   r.Recorder,
		},
		pods: make(map[string]context.CancelFunc),
	}
	r.sessions[key] = sess
	return sess, nil
}

func (r *BanPolicyReconciler) stopSession(key types.NamespacedName) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if sess, ok := r.sessions[key]; ok {
		for _, cancel := range sess.pods {
			cancel()
		}
		delete(r.sessions, key)
	}
}

func (r *BanPolicyReconciler) cleanupAllEnforcers(ctx context.Context, policy *v1alpha1.BanPolicy) error {
	for _, enf := range r.Enforcers {
		if err := enf.Cleanup(ctx, policy); err != nil {
			return err
		}
	}
	return nil
}

func (r *BanPolicyReconciler) cleanupInactiveEnforcers(ctx context.Context, policy *v1alpha1.BanPolicy) error {
	for mode, enf := range r.Enforcers {
		if policy.Spec.Enforcement.Mode != v1alpha1.EnforcementDryRun && mode == policy.Spec.Enforcement.Mode {
			continue
		}
		if err := enf.Cleanup(ctx, policy); err != nil {
			return err
		}
	}
	return nil
}

func (r *BanPolicyReconciler) deletePolicyMetrics(namespace, name string) {
	metrics.ActiveBans.DeleteLabelValues(namespace, name)
	metrics.WatchedPods.DeleteLabelValues(namespace, name)
	metrics.NetworkPolicyConflicts.DeleteLabelValues(namespace, name)
}

func (r *BanPolicyReconciler) markInvalid(ctx context.Context, policy *v1alpha1.BanPolicy, reason, message string) {
	metrics.WatchedPods.WithLabelValues(policy.Namespace, policy.Name).Set(0)
	key := client.ObjectKeyFromObject(policy)
	_ = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var latest v1alpha1.BanPolicy
		if err := r.Get(ctx, key, &latest); err != nil {
			return client.IgnoreNotFound(err)
		}
		if latest.Generation != policy.Generation {
			return nil
		}
		before := latest.Status.DeepCopy()
		latest.Status.ObservedGeneration = latest.Generation
		latest.Status.WatchedPods = 0
		meta.SetStatusCondition(&latest.Status.Conditions, metav1.Condition{
			Type:               "Ready",
			Status:             metav1.ConditionFalse,
			ObservedGeneration: latest.Generation,
			Reason:             reason,
			Message:            message,
		})
		if apiequality.Semantic.DeepEqual(before, &latest.Status) {
			return nil
		}
		return r.Status().Update(ctx, &latest)
	})
}

func (r *BanPolicyReconciler) emitEventf(obj runtime.Object, eventtype, reason, messageFmt string, args ...any) {
	if r.Recorder != nil {
		r.Recorder.Eventf(obj, eventtype, reason, messageFmt, args...)
	}
}

func (r *BanPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	mapPodToPolicies := func(ctx context.Context, obj client.Object) []reconcile.Request {
		var policies v1alpha1.BanPolicyList
		if err := r.List(ctx, &policies, client.InNamespace(obj.GetNamespace())); err != nil {
			return nil
		}
		podLabels := labels.Set(obj.GetLabels())
		var reqs []reconcile.Request
		for _, p := range policies.Items {
			sel, err := metav1.LabelSelectorAsSelector(&p.Spec.Selector)
			if err != nil || sel.Matches(podLabels) {
				reqs = append(reqs, reconcile.Request{
					NamespacedName: types.NamespacedName{Name: p.Name, Namespace: p.Namespace},
				})
			}
		}
		return reqs
	}

	mapBannedIPToPolicy := func(ctx context.Context, obj client.Object) []reconcile.Request {
		ban, ok := obj.(*v1alpha1.BannedIP)
		if !ok || ban.Spec.PolicyName == "" {
			return nil
		}
		return []reconcile.Request{{
			NamespacedName: types.NamespacedName{Name: ban.Spec.PolicyName, Namespace: ban.Namespace},
		}}
	}

	mapNetworkPolicyToPolicies := func(ctx context.Context, obj client.Object) []reconcile.Request {
		var policies v1alpha1.BanPolicyList
		if err := r.List(ctx, &policies, client.InNamespace(obj.GetNamespace())); err != nil {
			return nil
		}
		var reqs []reconcile.Request
		for i := range policies.Items {
			p := &policies.Items[i]
			if p.Spec.Enforcement.Mode != v1alpha1.EnforcementNetworkPolicy {
				continue
			}
			// Ignore events for our own managed NetworkPolicy to avoid redundant reconciles.
			if obj.GetName() == enforcer.ManagedNetworkPolicyName(p) {
				continue
			}
			reqs = append(reqs, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: p.Name, Namespace: p.Namespace},
			})
		}
		return reqs
	}

	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.BanPolicy{}).
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(mapPodToPolicies)).
		Watches(&v1alpha1.BannedIP{}, handler.EnqueueRequestsFromMapFunc(mapBannedIPToPolicy)).
		Watches(&networkingv1.NetworkPolicy{}, handler.EnqueueRequestsFromMapFunc(mapNetworkPolicyToPolicies)).
		Complete(r)
}
