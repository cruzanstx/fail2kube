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
	"github.com/cruzanstx/fail2kube/internal/blocklist"
	"github.com/cruzanstx/fail2kube/internal/detector"
	"github.com/cruzanstx/fail2kube/internal/enforcer"
	"github.com/cruzanstx/fail2kube/internal/metrics"
	"github.com/cruzanstx/fail2kube/internal/notifier"
)

const banPolicyFinalizer = "fail2kube.io/policy-finalizer"

type policySession struct {
	generation      int64
	isRecidive      bool
	isBlocklistOnly bool
	recidive        *detector.RecidiveTracker
	window          *detector.SlidingWindow
	tailer          *detector.PodTailer
	pods            map[string]context.CancelFunc
}

// BanPolicyReconciler manages pod log tailers, cross-jail recidive trackers,
// NetworkPolicy conflict detection, enforcer cleanup, and status reporting for BanPolicy jails.
type BanPolicyReconciler struct {
	client.Client
	Scheme     *runtime.Scheme
	KubeClient kubernetes.Interface
	Recorder   record.EventRecorder
	Enforcers  map[v1alpha1.EnforcementMode]enforcer.Enforcer
	Notifier   *notifier.Dispatcher
	Blocklists *BlocklistCache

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
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update;patch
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
			if r.Blocklists != nil {
				r.Blocklists.ForgetPolicy(req.NamespacedName)
			}
			r.deletePolicyMetrics(req.Namespace, req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if !policy.DeletionTimestamp.IsZero() {
		r.stopSession(req.NamespacedName)
		if r.Blocklists != nil {
			r.Blocklists.ForgetPolicy(req.NamespacedName)
		}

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

	sess, err := r.ensureSession(ctx, req.NamespacedName, &policy)
	if err != nil {
		r.stopSession(req.NamespacedName)
		r.markInvalid(ctx, &policy, "InvalidDetectionConfig", err.Error())
		return ctrl.Result{}, nil
	}

	var blocklistCount int32
	var blocklistSyncedAt *metav1.Time
	var blocklistRequeue time.Duration
	if len(policy.Spec.Blocklists) > 0 {
		blCache := r.blocklistCache()
		blCIDRs, syncedAt, requeueAfter, syncErrs := blCache.SyncPolicy(ctx, &policy, false)
		for _, syncErr := range syncErrs {
			logger.Error(syncErr, "blocklist source sync failed", "policy", policy.Name)
			r.emitEventf(&policy, corev1.EventTypeWarning, "BlocklistSyncError", "%v", syncErr)
		}
		blocklistCount = int32(len(blCIDRs))
		if !syncedAt.IsZero() {
			t := metav1.NewTime(syncedAt)
			blocklistSyncedAt = &t
		}
		blocklistRequeue = requeueAfter
		metrics.BlocklistCIDRs.WithLabelValues(policy.Namespace, policy.Name).Set(float64(blocklistCount))

		if err := syncPolicyEnforcement(ctx, r.Client, r.Enforcers, blCache, &policy, ""); err != nil {
			return ctrl.Result{}, err
		}
	} else {
		metrics.BlocklistCIDRs.WithLabelValues(policy.Namespace, policy.Name).Set(0)
		if r.Blocklists != nil && r.Blocklists.ForgetPolicy(req.NamespacedName) {
			if err := syncPolicyEnforcement(ctx, r.Client, r.Enforcers, r.Blocklists, &policy, ""); err != nil {
				return ctrl.Result{}, err
			}
		}
	}

	var watchedCount int32
	var readyCond metav1.Condition
	if sess.isBlocklistOnly {
		watchedCount = 0
		readyCond = metav1.Condition{
			Type:               "Ready",
			Status:             metav1.ConditionTrue,
			ObservedGeneration: policy.Generation,
			Reason:             "BlocklistActive",
			Message:            fmt.Sprintf("Enforcing %d blocklist CIDR(s)", blocklistCount),
		}
	} else if sess.isRecidive {
		if err := r.reconcileRecidive(ctx, &policy, sess); err != nil {
			return ctrl.Result{}, err
		}
		watchedCount = 0
		readyCond = metav1.Condition{
			Type:               "Ready",
			Status:             metav1.ConditionTrue,
			ObservedGeneration: policy.Generation,
			Reason:             "RecidiveWatching",
			Message:            "Watching BannedIP events for cross-jail recidive",
		}
	} else {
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
		watchedCount = int32(len(sess.pods))
		r.mu.Unlock()

		readyCond = metav1.Condition{
			Type:               "Ready",
			Status:             metav1.ConditionTrue,
			ObservedGeneration: policy.Generation,
			Reason:             "Watching",
			Message:            fmt.Sprintf("Watching %d pod(s)", watchedCount),
		}
	}

	if sess.window != nil && policy.Spec.StateCheckpoint != nil && policy.Spec.StateCheckpoint.Enabled {
		if err := saveStateCheckpoint(ctx, r.Client, r.Scheme, &policy, sess.window); err != nil {
			return ctrl.Result{}, err
		}
	}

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
		latest.Status.BlocklistCIDRs = blocklistCount
		latest.Status.BlocklistSyncedAt = blocklistSyncedAt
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
	if blocklistRequeue > 0 {
		return ctrl.Result{RequeueAfter: blocklistRequeue}, nil
	}
	return ctrl.Result{}, nil
}

func (r *BanPolicyReconciler) blocklistCache() *BlocklistCache {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.Blocklists == nil {
		r.Blocklists = NewBlocklistCache(blocklist.NewSyncer(blocklist.WithReader(r.Client)))
	}
	return r.Blocklists
}

func hasDetection(policy *v1alpha1.BanPolicy) bool {
	if policy == nil {
		return false
	}
	d := policy.Spec.Detection
	return d.Pattern != "" || len(d.Patterns) > 0 || d.Preset != "" || (d.Recidive != nil && d.Recidive.Enabled)
}

func isRecidivePolicy(policy *v1alpha1.BanPolicy) bool {
	return policy != nil && policy.Spec.Detection.Recidive != nil && policy.Spec.Detection.Recidive.Enabled
}

func hasCrossNamespaceSource(policy *v1alpha1.BanPolicy) bool {
	if !isRecidivePolicy(policy) {
		return false
	}
	for _, entry := range policy.Spec.Detection.Recidive.SourcePolicies {
		if strings.Contains(strings.TrimSpace(entry), "/") {
			return true
		}
	}
	return false
}

func recidiveMatchesNamespace(policy *v1alpha1.BanPolicy, banNS, banPolicyName string) bool {
	if !isRecidivePolicy(policy) {
		return false
	}
	if banNS == policy.Namespace {
		return true
	}
	qualified := banNS + "/" + banPolicyName
	for _, entry := range policy.Spec.Detection.Recidive.SourcePolicies {
		if strings.TrimSpace(entry) == qualified {
			return true
		}
	}
	return false
}

func (r *BanPolicyReconciler) ensureSession(ctx context.Context, key types.NamespacedName, policy *v1alpha1.BanPolicy) (*policySession, error) {
	r.mu.Lock()
	if r.sessions == nil {
		r.sessions = make(map[types.NamespacedName]*policySession)
	}
	if existing, ok := r.sessions[key]; ok && existing.generation == policy.Generation {
		r.mu.Unlock()
		return existing, nil
	}
	r.mu.Unlock()

	if !hasDetection(policy) && len(policy.Spec.Blocklists) > 0 {
		sess := &policySession{
			generation:      policy.Generation,
			isBlocklistOnly: true,
			pods:            make(map[string]context.CancelFunc),
		}
		return r.installSession(key, policy.Generation, sess), nil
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

	if err := hydrateWindowState(ctx, r.Client, policy, window); err != nil {
		log.FromContext(ctx).Error(err, "failed to hydrate offense state; continuing with fresh window", "policy", policy.Name)
	}

	if isRecidivePolicy(policy) {
		ignoreManual := true
		if policy.Spec.Detection.Recidive.IgnoreManualBans != nil {
			ignoreManual = *policy.Spec.Detection.Recidive.IgnoreManualBans
		}
		tracker, err := detector.NewRecidiveTracker(detector.RecidiveConfig{
			RecidivePolicyNamespace: policy.Namespace,
			RecidivePolicyName:      policy.Name,
			SourcePolicies:          policy.Spec.Detection.Recidive.SourcePolicies,
			ExcludePolicies:         policy.Spec.Detection.Recidive.ExcludePolicies,
			IgnoreManualBans:        ignoreManual,
			MaxRetry:                int32(maxRetry),
			FindTime:                policy.Spec.Threshold.FindTime.Duration,
			Allowlist:               policy.Spec.Allowlist,
		})
		if err != nil {
			return nil, fmt.Errorf("init recidive tracker: %w", err)
		}
		sess := &policySession{
			generation: policy.Generation,
			isRecidive: true,
			recidive:   tracker,
			window:     window,
			pods:       make(map[string]context.CancelFunc),
		}
		return r.installSession(key, policy.Generation, sess), nil
	}

	extractor, err := detector.NewExtractorFromSpec(policy.Spec.Detection)
	if err != nil {
		return nil, fmt.Errorf("compile detection spec: %w", err)
	}

	var geoEval *detector.GeoEvaluator
	if g := policy.Spec.Detection.Geo; g != nil {
		geoEval, err = detector.NewGeoEvaluator(detector.GeoConfig{
			CountryField:          g.CountryField,
			CountryRegex:          g.CountryRegex,
			MMDBPath:              g.MMDBPath,
			DenyCountries:         g.DenyCountries,
			AllowCountries:        g.AllowCountries,
			InstantBan:            g.InstantBan,
			BanDurationMultiplier: g.BanDurationMultiplier,
		})
		if err != nil {
			return nil, fmt.Errorf("init geo evaluator: %w", err)
		}
	}

	policyCopy := policy.DeepCopy()
	var onMaxBans func(ip string, activeBans int)
	if r.Notifier != nil && len(policyCopy.Spec.Notifications) > 0 {
		targets := notificationSpecsToTargets(policyCopy.Spec.Notifications)
		onMaxBans = func(ip string, activeBans int) {
			r.Notifier.Notify(notifier.Event{
				Type:          notifier.EventMaxBansReached,
				Timestamp:     time.Now().UTC(),
				Namespace:     policyCopy.Namespace,
				PolicyName:    policyCopy.Name,
				IP:            ip,
				Mode:          string(policyCopy.Spec.Enforcement.Mode),
				ActiveBans:    activeBans,
				MaxActiveBans: int(policyCopy.Spec.MaxActiveBans),
				Reason:        fmt.Sprintf("maxActiveBans (%d) reached", policyCopy.Spec.MaxActiveBans),
			}, targets)
		}
	}

	var onOffense func(cbCtx context.Context)
	if policyCopy.Spec.StateCheckpoint != nil && policyCopy.Spec.StateCheckpoint.Enabled {
		onOffense = func(cbCtx context.Context) {
			if err := saveStateCheckpoint(cbCtx, r.Client, r.Scheme, policyCopy, window); err != nil {
				log.FromContext(cbCtx).Error(err, "failed to save offense state checkpoint", "policy", policyCopy.Name)
			}
		}
	}

	sess := &policySession{
		generation: policy.Generation,
		window:     window,
		tailer: &detector.PodTailer{
			KubeClient:        r.KubeClient,
			Client:            r.Client,
			Policy:            policyCopy,
			Extractor:         extractor,
			Window:            window,
			Geo:               geoEval,
			Recorder:          r.Recorder,
			OnMaxBansReached:  onMaxBans,
			OnOffenseRecorded: onOffense,
		},
		pods: make(map[string]context.CancelFunc),
	}
	return r.installSession(key, policy.Generation, sess), nil
}

func (r *BanPolicyReconciler) installSession(key types.NamespacedName, generation int64, sess *policySession) *policySession {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sessions == nil {
		r.sessions = make(map[types.NamespacedName]*policySession)
	}
	if existing, ok := r.sessions[key]; ok {
		if existing.generation == generation {
			if sess.tailer != nil {
				_ = sess.tailer.Close()
			}
			return existing
		}
		for _, cancel := range existing.pods {
			cancel()
		}
		if existing.tailer != nil {
			_ = existing.tailer.Close()
		}
	}
	r.sessions[key] = sess
	return sess
}

func (r *BanPolicyReconciler) stopSession(key types.NamespacedName) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if sess, ok := r.sessions[key]; ok {
		for _, cancel := range sess.pods {
			cancel()
		}
		if sess.tailer != nil {
			_ = sess.tailer.Close()
		}
		delete(r.sessions, key)
	}
}

func (r *BanPolicyReconciler) reconcileRecidive(ctx context.Context, policy *v1alpha1.BanPolicy, sess *policySession) error {
	var allBans v1alpha1.BannedIPList
	if hasCrossNamespaceSource(policy) {
		if err := r.List(ctx, &allBans); err != nil {
			return err
		}
	} else {
		if err := r.List(ctx, &allBans, client.InNamespace(policy.Namespace)); err != nil {
			return err
		}
	}

	slices.SortFunc(allBans.Items, func(a, b v1alpha1.BannedIP) int {
		if a.CreationTimestamp.Time.Before(b.CreationTimestamp.Time) {
			return -1
		}
		if a.CreationTimestamp.Time.After(b.CreationTimestamp.Time) {
			return 1
		}
		return strings.Compare(string(a.UID), string(b.UID))
	})

	now := time.Now()
	cutoff := now.Add(-policy.Spec.Threshold.FindTime.Duration)
	for i := range allBans.Items {
		item := &allBans.Items[i]
		if !recidiveMatchesNamespace(policy, item.Namespace, item.Spec.PolicyName) {
			continue
		}
		ts := item.CreationTimestamp.Time
		if ts.IsZero() {
			ts = now
		}
		if ts.Before(cutoff) {
			continue
		}
		source := item.Spec.Source
		if source == "" {
			source = v1alpha1.BanSourceManual
		}
		triggered, count, cidr := sess.recidive.RecordBan(detector.BanEvent{
			UID:        string(item.UID),
			Namespace:  item.Namespace,
			PolicyName: item.Spec.PolicyName,
			IP:         item.Spec.IP,
			Source:     source,
			Timestamp:  ts,
		})
		if !triggered {
			continue
		}

		metrics.RecidiveTriggersTotal.WithLabelValues(policy.Namespace, policy.Name).Inc()
		if err := r.ensureRecidiveBannedIP(ctx, policy, sess, cidr, count, now); err != nil {
			log.FromContext(ctx).Error(err, "failed to create recidive BannedIP", "ip", cidr, "policy", policy.Name)
			continue
		}
		r.emitEventf(
			policy,
			corev1.EventTypeWarning,
			"RecidiveTriggered",
			"Escalated repeat offender %s (%d bans across source jails within %s)",
			cidr,
			count,
			policy.Spec.Threshold.FindTime.Duration,
		)
	}
	return nil
}

func (r *BanPolicyReconciler) ensureRecidiveBannedIP(
	ctx context.Context,
	policy *v1alpha1.BanPolicy,
	sess *policySession,
	cidr string,
	count int,
	now time.Time,
) error {
	name := detector.BannedIPResourceName(policy.Name, cidr)
	key := types.NamespacedName{Name: name, Namespace: policy.Namespace}

	var current v1alpha1.BannedIP
	getErr := r.Get(ctx, key, &current)
	exists := getErr == nil
	if getErr != nil && !apierrors.IsNotFound(getErr) {
		return getErr
	}

	if !exists && policy.Spec.MaxActiveBans > 0 {
		var existingList v1alpha1.BannedIPList
		if err := r.List(ctx, &existingList,
			client.InNamespace(policy.Namespace),
			client.MatchingFields{policyNameIndexKey: policy.Name},
		); err != nil {
			return err
		}
		activeCount := int32(0)
		for _, item := range existingList.Items {
			if item.DeletionTimestamp.IsZero() {
				activeCount++
			}
		}
		if activeCount >= policy.Spec.MaxActiveBans {
			metrics.MaxBansRejectedTotal.WithLabelValues(policy.Namespace, policy.Name).Inc()
			r.emitEventf(
				policy,
				corev1.EventTypeWarning,
				"MaxBansReached",
				"Skipped recidive ban for %s: maxActiveBans (%d) reached",
				cidr,
				policy.Spec.MaxActiveBans,
			)
			if r.Notifier != nil && len(policy.Spec.Notifications) > 0 {
				r.Notifier.Notify(notifier.Event{
					Type:          notifier.EventMaxBansReached,
					Timestamp:     time.Now().UTC(),
					Namespace:     policy.Namespace,
					PolicyName:    policy.Name,
					IP:            cidr,
					Mode:          string(policy.Spec.Enforcement.Mode),
					ActiveBans:    int(activeCount),
					MaxActiveBans: int(policy.Spec.MaxActiveBans),
					Reason:        fmt.Sprintf("maxActiveBans (%d) reached", policy.Spec.MaxActiveBans),
				}, notificationSpecsToTargets(policy.Spec.Notifications))
			}
			return fmt.Errorf("maxActiveBans (%d) reached for policy %s", policy.Spec.MaxActiveBans, policy.Name)
		}
	}

	banDuration := policy.Spec.Threshold.BanDuration.Duration
	offenses := int32(1)
	escalated := false
	if sess.window != nil {
		banDuration, offenses, escalated = sess.window.NextBanDuration(
			cidr,
			now,
			policy.Spec.Threshold.BanDuration.Duration,
			policy.Spec.Threshold.Increment,
		)
	}
	expiresAt := metav1.NewTime(now.Add(banDuration))
	reason := fmt.Sprintf("recidive: %d bans across source policies within %s", count, policy.Spec.Threshold.FindTime.Duration)
	if escalated {
		reason = fmt.Sprintf("%s (offense #%d, escalated to %s)", reason, offenses, banDuration)
	}

	if exists {
		if current.Spec.ExpiresAt != nil || current.Spec.Source != v1alpha1.BanSourceManual {
			current.Spec.ExpiresAt = &expiresAt
		}
		current.Spec.Reason = reason
		if offenses > current.Spec.OffenseCount {
			current.Spec.OffenseCount = offenses
		}
		if err := r.Update(ctx, &current); err != nil {
			return err
		}
		if escalated {
			metrics.BansEscalatedTotal.WithLabelValues(policy.Namespace, policy.Name).Inc()
		}
		if err := saveStateCheckpoint(ctx, r.Client, r.Scheme, policy, sess.window); err != nil {
			log.FromContext(ctx).Error(err, "failed to save offense state checkpoint", "policy", policy.Name)
		}
		return nil
	}

	ban := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: policy.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "fail2kube",
				"fail2kube.io/policy":          policy.Name,
			},
		},
		Spec: v1alpha1.BannedIPSpec{
			IP:           cidr,
			PolicyName:   policy.Name,
			ExpiresAt:    &expiresAt,
			Reason:       reason,
			OffenseCount: offenses,
			Source:       v1alpha1.BanSourceRecidive,
		},
	}
	if err := r.Create(ctx, ban); err != nil {
		return err
	}

	metrics.BansCreatedTotal.WithLabelValues(policy.Namespace, policy.Name, v1alpha1.BanSourceRecidive).Inc()
	if escalated {
		metrics.BansEscalatedTotal.WithLabelValues(policy.Namespace, policy.Name).Inc()
	}
	if err := saveStateCheckpoint(ctx, r.Client, r.Scheme, policy, sess.window); err != nil {
		log.FromContext(ctx).Error(err, "failed to save offense state checkpoint", "policy", policy.Name)
	}
	return nil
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
	metrics.BlocklistCIDRs.DeleteLabelValues(namespace, name)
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
		for i := range policies.Items {
			p := &policies.Items[i]
			if isRecidivePolicy(p) || !hasDetection(p) {
				continue
			}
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
		reqs := []reconcile.Request{{
			NamespacedName: types.NamespacedName{Name: ban.Spec.PolicyName, Namespace: ban.Namespace},
		}}

		var policies v1alpha1.BanPolicyList
		if err := r.List(ctx, &policies); err != nil {
			return reqs
		}
		for i := range policies.Items {
			p := &policies.Items[i]
			if !isRecidivePolicy(p) {
				continue
			}
			if p.Namespace == ban.Namespace && p.Name == ban.Spec.PolicyName {
				continue
			}
			if recidiveMatchesNamespace(p, ban.Namespace, ban.Spec.PolicyName) {
				reqs = append(reqs, reconcile.Request{
					NamespacedName: types.NamespacedName{Name: p.Name, Namespace: p.Namespace},
				})
			}
		}
		return reqs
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

	mapConfigMapToPolicies := func(ctx context.Context, obj client.Object) []reconcile.Request {
		var policies v1alpha1.BanPolicyList
		if err := r.List(ctx, &policies); err != nil {
			return nil
		}
		var reqs []reconcile.Request
		for i := range policies.Items {
			p := &policies.Items[i]
			for _, bl := range p.Spec.Blocklists {
				if bl.ConfigMapRef == nil {
					continue
				}
				refNS := strings.TrimSpace(bl.ConfigMapRef.Namespace)
				if refNS == "" {
					refNS = p.Namespace
				}
				if refNS == obj.GetNamespace() && bl.ConfigMapRef.Name == obj.GetName() {
					key := types.NamespacedName{Name: p.Name, Namespace: p.Namespace}
					if r.Blocklists != nil {
						r.Blocklists.InvalidatePolicy(key)
					}
					reqs = append(reqs, reconcile.Request{NamespacedName: key})
					break
				}
			}
		}
		return reqs
	}

	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.BanPolicy{}).
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(mapPodToPolicies)).
		Watches(&v1alpha1.BannedIP{}, handler.EnqueueRequestsFromMapFunc(mapBannedIPToPolicy)).
		Watches(&networkingv1.NetworkPolicy{}, handler.EnqueueRequestsFromMapFunc(mapNetworkPolicyToPolicies)).
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(mapConfigMapToPolicies)).
		Complete(r)
}
