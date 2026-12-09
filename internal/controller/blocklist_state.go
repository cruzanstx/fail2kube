package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
	"github.com/cruzanstx/fail2kube/internal/blocklist"
	"github.com/cruzanstx/fail2kube/internal/detector"
	"github.com/cruzanstx/fail2kube/internal/enforcer"
	"github.com/cruzanstx/fail2kube/internal/metrics"
)

const (
	defaultBlocklistMaxCIDRs = 5000
	defaultRecidiveWindow    = 24 * time.Hour
	stateCheckpointDataKey   = "offenses.json"
	blocklistErrorRetryAfter = 30 * time.Second
)

type policyBlocklistState struct {
	generation int64
	cidrs      []string
	syncedAt   time.Time
	sourceKeys []string
}

// BlocklistCache wraps blocklist.Syncer and stores allowlist-filtered blocklist CIDRs
// per BanPolicy so BanPolicyReconciler and BannedIPReconciler share one consistent view.
type BlocklistCache struct {
	Syncer *blocklist.Syncer

	mu       sync.RWMutex
	policies map[types.NamespacedName]policyBlocklistState
}

// NewBlocklistCache creates a thread-safe BlocklistCache backed by syncer.
func NewBlocklistCache(syncer *blocklist.Syncer) *BlocklistCache {
	if syncer == nil {
		syncer = blocklist.NewSyncer()
	}
	return &BlocklistCache{
		Syncer:   syncer,
		policies: make(map[types.NamespacedName]policyBlocklistState),
	}
}

// GetCIDRs returns a copy of the currently cached blocklist CIDRs for policyKey.
func (c *BlocklistCache) GetCIDRs(policyKey types.NamespacedName) []string {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	state, ok := c.policies[policyKey]
	if !ok || len(state.cidrs) == 0 {
		return nil
	}
	return slices.Clone(state.cidrs)
}

// InvalidatePolicy marks policyKey as due for immediate re-sync on the next reconcile.
func (c *BlocklistCache) InvalidatePolicy(policyKey types.NamespacedName) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if state, ok := c.policies[policyKey]; ok {
		state.syncedAt = time.Time{}
		c.policies[policyKey] = state
	}
	c.mu.Unlock()
}

// ForgetPolicy drops all cached CIDRs and Syncer ETag/Last-Modified entries owned by policyKey.
func (c *BlocklistCache) ForgetPolicy(policyKey types.NamespacedName) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	state, existed := c.policies[policyKey]
	delete(c.policies, policyKey)
	c.mu.Unlock()

	if existed && c.Syncer != nil {
		for _, k := range state.sourceKeys {
			c.Syncer.Forget(k)
		}
	}
	return existed
}

// SyncPolicy syncs policy.Spec.Blocklists when due (or when policy generation changed / forced),
// filters allowlisted CIDRs, updates the shared cache, and returns the synced CIDRs, sync timestamp,
// next requeue interval, and whether any source failed.
func (c *BlocklistCache) SyncPolicy(
	ctx context.Context,
	policy *v1alpha1.BanPolicy,
	force bool,
) (cidrs []string, syncedAt time.Time, requeueAfter time.Duration, syncErrs []error) {
	if c == nil || len(policy.Spec.Blocklists) == 0 {
		return nil, time.Time{}, 0, nil
	}

	policyKey := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Name}
	sources := blocklistSpecsToConfigs(policy.Namespace, policy.Spec.Blocklists)
	minRefresh := minRefreshInterval(sources)

	c.mu.RLock()
	prev, hasPrev := c.policies[policyKey]
	c.mu.RUnlock()

	now := time.Now().UTC()
	if !force && hasPrev && prev.generation == policy.Generation && !prev.syncedAt.IsZero() {
		elapsed := now.Sub(prev.syncedAt)
		if elapsed < minRefresh {
			remaining := minRefresh - elapsed
			if remaining < time.Second {
				remaining = time.Second
			}
			return slices.Clone(prev.cidrs), prev.syncedAt, remaining, nil
		}
	}

	newKeys := make([]string, 0, len(sources))
	seen := make(map[string]struct{})
	merged := make([]string, 0)
	succeeded := 0

	for _, src := range sources {
		srcKey := blocklist.SourceKey(src)
		if srcKey != "" {
			newKeys = append(newKeys, srcKey)
		}
		res, err := c.Syncer.Sync(ctx, src)
		if err != nil {
			syncErrs = append(syncErrs, err)
			sourceLabel := src.Name
			if sourceLabel == "" {
				sourceLabel = srcKey
			}
			metrics.BlocklistSyncErrorsTotal.WithLabelValues(policy.Namespace, policy.Name, sourceLabel).Inc()
			continue
		}
		succeeded++
		for _, cidr := range res.CIDRs {
			if _, dup := seen[cidr]; dup {
				continue
			}
			seen[cidr] = struct{}{}
			merged = append(merged, cidr)
		}
	}

	// Forget any removed source keys from previous generation.
	if hasPrev && c.Syncer != nil {
		keep := make(map[string]struct{}, len(newKeys))
		for _, k := range newKeys {
			keep[k] = struct{}{}
		}
		for _, oldKey := range prev.sourceKeys {
			if _, ok := keep[oldKey]; !ok {
				c.Syncer.Forget(oldKey)
			}
		}
	}

	// If every source failed and we already have a previous good snapshot for the same generation,
	// keep serving the previous CIDRs and retry shortly.
	if succeeded == 0 && len(syncErrs) > 0 && hasPrev && prev.generation == policy.Generation {
		return slices.Clone(prev.cidrs), prev.syncedAt, blocklistErrorRetryAfter, syncErrs
	}

	slices.Sort(merged)
	filtered := filterAllowlistedCIDRs(merged, policy.Spec.Allowlist)

	globalMax := int(policy.Spec.BlocklistMaxCIDRs)
	if globalMax <= 0 {
		globalMax = defaultBlocklistMaxCIDRs
	}
	if len(filtered) > globalMax {
		filtered = filtered[:globalMax]
	}

	syncTime := time.Now().UTC().Truncate(time.Second)
	c.mu.Lock()
	c.policies[policyKey] = policyBlocklistState{
		generation: policy.Generation,
		cidrs:      slices.Clone(filtered),
		syncedAt:   syncTime,
		sourceKeys: newKeys,
	}
	c.mu.Unlock()

	nextRequeue := minRefresh
	if len(syncErrs) > 0 && blocklistErrorRetryAfter < nextRequeue {
		nextRequeue = blocklistErrorRetryAfter
	}
	return filtered, syncTime, nextRequeue, syncErrs
}

func blocklistSpecsToConfigs(policyNamespace string, specs []v1alpha1.BlocklistSourceSpec) []blocklist.SourceConfig {
	out := make([]blocklist.SourceConfig, 0, len(specs))
	for _, s := range specs {
		cfg := blocklist.SourceConfig{
			Name:            s.Name,
			Preset:          s.Preset,
			URL:             s.URL,
			RefreshInterval: s.RefreshInterval.Duration,
			MaxCIDRs:        int(s.MaxCIDRs),
			Headers:         s.Headers,
			Timeout:         s.Timeout.Duration,
		}
		if s.ConfigMapRef != nil {
			ns := strings.TrimSpace(s.ConfigMapRef.Namespace)
			if ns == "" {
				ns = policyNamespace
			}
			cfg.ConfigMapRef = &blocklist.ConfigMapRef{
				Namespace: ns,
				Name:      s.ConfigMapRef.Name,
				Key:       s.ConfigMapRef.Key,
			}
		}
		out = append(out, cfg)
	}
	return out
}

func minRefreshInterval(sources []blocklist.SourceConfig) time.Duration {
	if len(sources) == 0 {
		return blocklist.DefaultRefreshInterval
	}
	minDur := sources[0].EffectiveRefreshInterval()
	for _, src := range sources[1:] {
		if d := src.EffectiveRefreshInterval(); d < minDur {
			minDur = d
		}
	}
	if minDur <= 0 {
		return blocklist.DefaultRefreshInterval
	}
	return minDur
}

func parseAllowlistPrefixes(allowlist []string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(allowlist))
	for _, entry := range allowlist {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if p, err := netip.ParsePrefix(trimmed); err == nil {
			masked := p.Masked()
			addr := masked.Addr().Unmap()
			bits := masked.Bits()
			if p.Addr().Is4In6() && bits >= 96 {
				bits -= 96
			}
			prefixes = append(prefixes, netip.PrefixFrom(addr, bits).Masked())
			continue
		}
		if addr, err := netip.ParseAddr(trimmed); err == nil {
			addr = addr.Unmap()
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			prefixes = append(prefixes, netip.PrefixFrom(addr, bits))
		}
	}
	return prefixes
}

func filterAllowlistedCIDRs(cidrs, allowlist []string) []string {
	if len(cidrs) == 0 || len(allowlist) == 0 {
		return cidrs
	}
	allowed := parseAllowlistPrefixes(allowlist)
	if len(allowed) == 0 {
		return cidrs
	}
	out := make([]string, 0, len(cidrs))
	for _, raw := range cidrs {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			if addr, addrErr := netip.ParseAddr(raw); addrErr == nil {
				addr = addr.Unmap()
				bits := 32
				if addr.Is6() {
					bits = 128
				}
				p = netip.PrefixFrom(addr, bits)
			} else {
				continue
			}
		}
		exempt := false
		for _, a := range allowed {
			if a.Overlaps(p) {
				exempt = true
				break
			}
		}
		if !exempt {
			out = append(out, raw)
		}
	}
	return out
}

// syncPolicyEnforcement merges active BannedIP CIDRs and cached blocklist CIDRs for policy
// and reconciles them onto the active enforcement backend.
func syncPolicyEnforcement(
	ctx context.Context,
	c client.Client,
	enforcers map[v1alpha1.EnforcementMode]enforcer.Enforcer,
	blocklists *BlocklistCache,
	policy *v1alpha1.BanPolicy,
	excludeBanName string,
) error {
	if !policy.DeletionTimestamp.IsZero() {
		return nil
	}
	if policy.Spec.Enforcement.Mode == v1alpha1.EnforcementDryRun {
		for _, enf := range enforcers {
			if err := enf.Cleanup(ctx, policy); err != nil {
				return err
			}
		}
		return nil
	}

	enf, ok := enforcers[policy.Spec.Enforcement.Mode]
	if !ok {
		return fmt.Errorf("no enforcer registered for mode %q", policy.Spec.Enforcement.Mode)
	}

	for mode, otherEnf := range enforcers {
		if mode == policy.Spec.Enforcement.Mode {
			continue
		}
		if err := otherEnf.Cleanup(ctx, policy); err != nil {
			return err
		}
	}

	var list v1alpha1.BannedIPList
	if err := c.List(ctx, &list,
		client.InNamespace(policy.Namespace),
		client.MatchingFields{policyNameIndexKey: policy.Name},
	); err != nil {
		return err
	}

	now := time.Now()
	var blocklistCIDRs []string
	if blocklists != nil {
		blocklistCIDRs = blocklists.GetCIDRs(types.NamespacedName{
			Namespace: policy.Namespace,
			Name:      policy.Name,
		})
	}

	activeIPs := make([]string, 0, len(list.Items)+len(blocklistCIDRs))
	for _, item := range list.Items {
		if item.Name == excludeBanName || !item.DeletionTimestamp.IsZero() {
			continue
		}
		if item.Spec.ExpiresAt != nil && !item.Spec.ExpiresAt.Time.After(now) {
			continue
		}
		activeIPs = append(activeIPs, item.Spec.IP)
	}
	activeIPs = append(activeIPs, blocklistCIDRs...)

	return enf.Sync(ctx, policy, activeIPs)
}

func checkpointConfigMapName(policy *v1alpha1.BanPolicy) string {
	if policy.Spec.StateCheckpoint != nil && strings.TrimSpace(policy.Spec.StateCheckpoint.ConfigMapName) != "" {
		return strings.TrimSpace(policy.Spec.StateCheckpoint.ConfigMapName)
	}
	return fmt.Sprintf("fail2kube-state-%s", policy.Name)
}

func recidiveWindowDuration(policy *v1alpha1.BanPolicy) time.Duration {
	if policy != nil && policy.Spec.Threshold.Increment != nil && policy.Spec.Threshold.Increment.RecidiveWindow.Duration > 0 {
		return policy.Spec.Threshold.Increment.RecidiveWindow.Duration
	}
	return defaultRecidiveWindow
}

func checkpointMaxEntries(policy *v1alpha1.BanPolicy) int {
	if policy != nil && policy.Spec.StateCheckpoint != nil && policy.Spec.StateCheckpoint.MaxEntries > 0 {
		return int(policy.Spec.StateCheckpoint.MaxEntries)
	}
	return detector.DefaultMaxOffenseEntries
}

func activeBannedIPOffenseRecords(ctx context.Context, c client.Client, policy *v1alpha1.BanPolicy) ([]detector.OffenseRecord, error) {
	var banList v1alpha1.BannedIPList
	if err := c.List(ctx, &banList,
		client.InNamespace(policy.Namespace),
		client.MatchingFields{policyNameIndexKey: policy.Name},
	); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	records := make([]detector.OffenseRecord, 0, len(banList.Items))
	for _, item := range banList.Items {
		if !item.DeletionTimestamp.IsZero() {
			continue
		}
		count := item.Spec.OffenseCount
		if count < 1 {
			count = 1
		}
		last := item.CreationTimestamp.Time.UTC()
		if last.IsZero() {
			last = now
		}
		var expires time.Time
		if item.Spec.ExpiresAt != nil {
			expires = item.Spec.ExpiresAt.Time.UTC()
		}
		records = append(records, detector.OffenseRecord{
			IP:          item.Spec.IP,
			Count:       count,
			LastOffense: last,
			ExpiresAt:   expires,
		})
	}
	return records, nil
}

func hydrateWindowState(ctx context.Context, c client.Client, policy *v1alpha1.BanPolicy, window *detector.SlidingWindow) error {
	if window == nil {
		return nil
	}
	now := time.Now().UTC()
	recidiveWindow := recidiveWindowDuration(policy)

	var checkpointRecords map[string]detector.OffenseRecord
	if policy.Spec.StateCheckpoint != nil && policy.Spec.StateCheckpoint.Enabled {
		var cm corev1.ConfigMap
		cmKey := types.NamespacedName{
			Namespace: policy.Namespace,
			Name:      checkpointConfigMapName(policy),
		}
		if err := c.Get(ctx, cmKey, &cm); err == nil {
			if raw, ok := cm.Data[stateCheckpointDataKey]; ok && strings.TrimSpace(raw) != "" {
				if parsed, parseErr := detector.UnmarshalOffenseSnapshot([]byte(raw), now, recidiveWindow); parseErr == nil {
					checkpointRecords = parsed
				}
			}
		} else if !apierrors.IsNotFound(err) {
			return err
		}
	}

	activeBans, err := activeBannedIPOffenseRecords(ctx, c, policy)
	if err != nil {
		return err
	}

	merged := detector.MergeActiveBannedIPs(checkpointRecords, activeBans)
	window.HydrateOffenses(merged)
	return nil
}

func saveStateCheckpoint(
	ctx context.Context,
	c client.Client,
	scheme *runtime.Scheme,
	policy *v1alpha1.BanPolicy,
	window *detector.SlidingWindow,
) error {
	if policy == nil || policy.Spec.StateCheckpoint == nil || !policy.Spec.StateCheckpoint.Enabled || window == nil {
		return nil
	}
	now := time.Now().UTC()
	recidiveWindow := recidiveWindowDuration(policy)
	maxEntries := checkpointMaxEntries(policy)

	exported := window.ExportOffenses(now)
	if activeBans, err := activeBannedIPOffenseRecords(ctx, c, policy); err == nil && len(activeBans) > 0 {
		exported = detector.MergeActiveBannedIPs(exported, activeBans)
	}

	payload, err := detector.MarshalOffenseSnapshot(exported, now, recidiveWindow, maxEntries)
	if err != nil {
		return err
	}

	var newSnap detector.OffenseSnapshot
	_ = json.Unmarshal(payload, &newSnap)

	cmName := checkpointConfigMapName(policy)
	cmKey := types.NamespacedName{Namespace: policy.Namespace, Name: cmName}

	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var cm corev1.ConfigMap
		err := c.Get(ctx, cmKey, &cm)
		if apierrors.IsNotFound(err) {
			cm = corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:      cmName,
					Namespace: policy.Namespace,
					Labels: map[string]string{
						"app.kubernetes.io/managed-by": "fail2kube",
						"fail2kube.io/policy":          policy.Name,
					},
				},
				Data: map[string]string{
					stateCheckpointDataKey: string(payload),
				},
			}
			if scheme != nil {
				if err := controllerutil.SetControllerReference(policy, &cm, scheme); err != nil {
					return err
				}
			}
			return c.Create(ctx, &cm)
		}
		if err != nil {
			return err
		}

		// Skip no-op updates when the persisted records are unchanged.
		if existingRaw, ok := cm.Data[stateCheckpointDataKey]; ok {
			var existingSnap detector.OffenseSnapshot
			if json.Unmarshal([]byte(existingRaw), &existingSnap) == nil &&
				existingSnap.Version == newSnap.Version &&
				apiequality.Semantic.DeepEqual(existingSnap.Records, newSnap.Records) {
				return nil
			}
		}

		if cm.Data == nil {
			cm.Data = make(map[string]string, 1)
		}
		cm.Data[stateCheckpointDataKey] = string(payload)
		if scheme != nil {
			_ = controllerutil.SetControllerReference(policy, &cm, scheme)
		}
		return c.Update(ctx, &cm)
	})
}

func apiHistoryToDetector(in []v1alpha1.BanHistoryEntry) []detector.BanHistoryEntry {
	if len(in) == 0 {
		return nil
	}
	out := make([]detector.BanHistoryEntry, 0, len(in))
	for _, e := range in {
		d := detector.BanHistoryEntry{
			IP:           e.IP,
			Source:       e.Source,
			Country:      e.Country,
			OffenseCount: e.OffenseCount,
			BannedAt:     e.BannedAt.Time.UTC(),
			Reason:       e.Reason,
		}
		if e.ExpiresAt != nil {
			t := e.ExpiresAt.Time.UTC()
			d.ExpiresAt = &t
		}
		if e.UnbannedAt != nil {
			t := e.UnbannedAt.Time.UTC()
			d.UnbannedAt = &t
		}
		out = append(out, d)
	}
	return out
}

func detectorHistoryToAPI(in []detector.BanHistoryEntry) []v1alpha1.BanHistoryEntry {
	if len(in) == 0 {
		return nil
	}
	out := make([]v1alpha1.BanHistoryEntry, 0, len(in))
	for _, e := range in {
		a := v1alpha1.BanHistoryEntry{
			IP:           e.IP,
			Source:       e.Source,
			Country:      e.Country,
			OffenseCount: e.OffenseCount,
			BannedAt:     metav1.NewTime(e.BannedAt.UTC()),
			Reason:       e.Reason,
		}
		if e.ExpiresAt != nil {
			t := metav1.NewTime(e.ExpiresAt.UTC())
			a.ExpiresAt = &t
		}
		if e.UnbannedAt != nil {
			t := metav1.NewTime(e.UnbannedAt.UTC())
			a.UnbannedAt = &t
		}
		out = append(out, a)
	}
	return out
}

func recordBanHistory(
	ctx context.Context,
	c client.Client,
	policyKey types.NamespacedName,
	ban *v1alpha1.BannedIP,
	unbannedAt *time.Time,
) error {
	if ban == nil {
		return nil
	}
	source := ban.Spec.Source
	if source == "" {
		source = v1alpha1.BanSourceManual
	}
	offenses := ban.Spec.OffenseCount
	if offenses <= 0 {
		offenses = 1
	}
	bannedAt := ban.CreationTimestamp.Time.UTC().Truncate(time.Second)
	if bannedAt.IsZero() {
		bannedAt = time.Now().UTC().Truncate(time.Second)
	}

	var expiresPtr *time.Time
	if ban.Spec.ExpiresAt != nil {
		t := ban.Spec.ExpiresAt.Time.UTC().Truncate(time.Second)
		expiresPtr = &t
	}
	var unbannedPtr *time.Time
	if unbannedAt != nil {
		t := unbannedAt.UTC().Truncate(time.Second)
		unbannedPtr = &t
	}

	entry := detector.BanHistoryEntry{
		IP:           ban.Spec.IP,
		Source:       source,
		Country:      ban.Spec.Country,
		OffenseCount: offenses,
		BannedAt:     bannedAt,
		ExpiresAt:    expiresPtr,
		UnbannedAt:   unbannedPtr,
		Reason:       ban.Spec.Reason,
	}

	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var latest v1alpha1.BanPolicy
		if err := c.Get(ctx, policyKey, &latest); err != nil {
			return client.IgnoreNotFound(err)
		}
		if !latest.DeletionTimestamp.IsZero() {
			return nil
		}
		existing := apiHistoryToDetector(latest.Status.RecentBans)
		updated, changed := detector.UpsertBanHistory(existing, entry, int(latest.Spec.MaxBanHistory))
		if !changed {
			return nil
		}
		latest.Status.RecentBans = detectorHistoryToAPI(updated)
		return c.Status().Update(ctx, &latest)
	})
}
