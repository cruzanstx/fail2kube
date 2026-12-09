package detector

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
	"github.com/cruzanstx/fail2kube/internal/metrics"
)

const (
	defaultInitialBackoff  = time.Second
	defaultMaxBackoff      = 30 * time.Second
	defaultMaxDedupEntries = 1024
)

// PodTailer streams logs from pods matched by a BanPolicy and creates BannedIP CRs on threshold breaches.
type PodTailer struct {
	KubeClient        kubernetes.Interface
	Client            client.Client
	Policy            *v1alpha1.BanPolicy
	Extractor         *Extractor
	Window            *SlidingWindow
	Geo               *GeoEvaluator
	Recorder          record.EventRecorder
	OnMaxBansReached  func(ip string, activeBans int)
	OnOffenseRecorded func(ctx context.Context)

	// Optional test overrides for reconnect backoff.
	initialBackoff time.Duration
	maxBackoff     time.Duration
}

// Close releases resources held by the PodTailer (such as an open MMDB reader).
func (t *PodTailer) Close() error {
	if t == nil || t.Geo == nil {
		return nil
	}
	return t.Geo.Close()
}

// lineDeduper tracks the highest seen Kubernetes log timestamp for a single container
// and a bounded set of line hashes seen at that exact timestamp, preventing double-counting
// of boundary-second lines redelivered across stream reconnects or container restarts.
type lineDeduper struct {
	hasLast    bool
	lastTS     time.Time
	seenAtLast map[[sha256.Size]byte]struct{}
	order      [][sha256.Size]byte
	maxEntries int
}

func newLineDeduper(maxEntries int) *lineDeduper {
	if maxEntries < 1 {
		maxEntries = defaultMaxDedupEntries
	}
	return &lineDeduper{
		seenAtLast: make(map[[sha256.Size]byte]struct{}),
		maxEntries: maxEntries,
	}
}

// Accept returns true if the timestamped log line has not been seen before.
func (d *lineDeduper) Accept(ts time.Time, content string) bool {
	h := sha256.Sum256([]byte(content))

	if !d.hasLast {
		d.hasLast = true
		d.lastTS = ts
		d.seenAtLast[h] = struct{}{}
		d.order = append(d.order, h)
		return true
	}

	if ts.Before(d.lastTS) {
		return false
	}

	if ts.After(d.lastTS) {
		d.lastTS = ts
		clear(d.seenAtLast)
		d.order = d.order[:0]
		d.seenAtLast[h] = struct{}{}
		d.order = append(d.order, h)
		return true
	}

	// ts.Equal(d.lastTS)
	if _, exists := d.seenAtLast[h]; exists {
		return false
	}
	if len(d.seenAtLast) >= d.maxEntries && len(d.order) > 0 {
		evict := d.order[0]
		d.order = d.order[1:]
		delete(d.seenAtLast, evict)
	}
	d.seenAtLast[h] = struct{}{}
	d.order = append(d.order, h)
	return true
}

// parseTimestampedLogLine splits a Kubernetes log line emitted with Timestamps=true
// ("<RFC3339Nano> <raw line>") into its timestamp and original log content.
func parseTimestampedLogLine(raw string) (time.Time, string, bool) {
	if idx := strings.IndexByte(raw, ' '); idx > 0 {
		if ts, err := time.Parse(time.RFC3339Nano, raw[:idx]); err == nil {
			return ts, raw[idx+1:], true
		}
	}
	if ts, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return ts, "", true
	}
	return time.Time{}, raw, false
}

func (t *PodTailer) reconnectInitialBackoff() time.Duration {
	if t.initialBackoff > 0 {
		return t.initialBackoff
	}
	return defaultInitialBackoff
}

func (t *PodTailer) reconnectMaxBackoff() time.Duration {
	if t.maxBackoff > 0 {
		return t.maxBackoff
	}
	return defaultMaxBackoff
}

// Run tails logs from podName until ctx is cancelled, reconnecting with exponential backoff on stream errors.
// When policy.Spec.Detection.ContainerName is empty, all containers in pod.Spec.Containers are tailed concurrently.
func (t *PodTailer) Run(ctx context.Context, podName string) {
	if t.KubeClient == nil || t.Policy == nil {
		return
	}

	containers, ok := t.resolveContainers(ctx, podName)
	if !ok || len(containers) == 0 {
		return
	}

	if len(containers) == 1 {
		t.runContainer(ctx, podName, containers[0])
		return
	}

	var wg sync.WaitGroup
	for _, containerName := range containers {
		wg.Add(1)
		go func(c string) {
			defer wg.Done()
			t.runContainer(ctx, podName, c)
		}(containerName)
	}
	wg.Wait()
}

func (t *PodTailer) resolveContainers(ctx context.Context, podName string) ([]string, bool) {
	if c := t.Policy.Spec.Detection.ContainerName; c != "" {
		return []string{c}, true
	}

	logger := log.FromContext(ctx).WithValues("policy", t.Policy.Name, "pod", podName)
	backoff := t.reconnectInitialBackoff()
	maxBackoff := t.reconnectMaxBackoff()

	for {
		if ctx.Err() != nil {
			return nil, false
		}

		pod, err := t.KubeClient.CoreV1().Pods(t.Policy.Namespace).Get(ctx, podName, metav1.GetOptions{})
		if err == nil {
			containers := make([]string, 0, len(pod.Spec.Containers))
			seen := make(map[string]struct{}, len(pod.Spec.Containers))
			for _, c := range pod.Spec.Containers {
				if c.Name == "" {
					continue
				}
				if _, dup := seen[c.Name]; dup {
					continue
				}
				seen[c.Name] = struct{}{}
				containers = append(containers, c.Name)
			}
			if len(containers) == 0 {
				return []string{""}, true
			}
			return containers, true
		}

		if ctx.Err() != nil {
			return nil, false
		}
		logger.Error(err, "failed to fetch pod containers; retrying", "backoff", backoff)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, false
		case <-timer.C:
		}
		if backoff < maxBackoff {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

func (t *PodTailer) runContainer(ctx context.Context, podName, containerName string) {
	logger := log.FromContext(ctx).WithValues("policy", t.Policy.Name, "pod", podName, "container", containerName)
	since := metav1.Now()
	initialBackoff := t.reconnectInitialBackoff()
	maxBackoff := t.reconnectMaxBackoff()
	backoff := initialBackoff
	dedup := newLineDeduper(defaultMaxDedupEntries)

	for {
		if ctx.Err() != nil {
			return
		}

		connected, err := t.streamOnce(ctx, podName, containerName, &since, dedup)
		if ctx.Err() != nil {
			return
		}
		if connected {
			backoff = initialBackoff
		}
		if err != nil {
			logger.Error(err, "log stream ended; reconnecting", "backoff", backoff)
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if backoff < maxBackoff {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

func (t *PodTailer) streamOnce(ctx context.Context, podName, containerName string, since *metav1.Time, dedup *lineDeduper) (bool, error) {
	opts := &corev1.PodLogOptions{
		Container:  containerName,
		Follow:     true,
		SinceTime:  since,
		Timestamps: true,
	}

	stream, err := t.KubeClient.CoreV1().Pods(t.Policy.Namespace).GetLogs(podName, opts).Stream(ctx)
	if err != nil {
		return false, err
	}
	defer stream.Close()

	scanner := bufio.NewScanner(stream)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		now := time.Now()
		ts, line, hasTS := parseTimestampedLogLine(scanner.Text())
		if hasTS {
			if dedup != nil && !dedup.Accept(ts, line) {
				continue
			}
			*since = metav1.NewTime(ts)
		} else {
			*since = metav1.NewTime(now)
		}

		ip, ok := t.Extractor.ExtractIP(line)
		if !ok {
			continue
		}
		metrics.LogMatchesTotal.WithLabelValues(t.Policy.Namespace, t.Policy.Name).Inc()

		if t.Window.IsAllowlisted(ip) {
			continue
		}

		geoDecision := GeoDecision{DurationMultiplier: 1}
		if t.Geo != nil && t.Geo.Enabled() {
			addr, _ := netip.ParseAddr(ip)
			geoDecision = t.Geo.Evaluate(line, addr)
			if geoDecision.Matched {
				metrics.GeoMatchesTotal.WithLabelValues(t.Policy.Namespace, t.Policy.Name, geoDecision.Country).Inc()
			}
		}

		if geoDecision.Matched && geoDecision.InstantBan {
			if err := t.ensureBannedIPWithGeo(ctx, ip, 1, now, geoDecision); err != nil {
				log.FromContext(ctx).Error(err, "failed to create geo instant BannedIP", "ip", ip, "country", geoDecision.Country)
			}
			continue
		}

		if triggered, count := t.Window.Record(ip, now); triggered {
			if err := t.ensureBannedIPWithGeo(ctx, ip, count, now, geoDecision); err != nil {
				log.FromContext(ctx).Error(err, "failed to create BannedIP", "ip", ip)
			}
		}
	}
	return true, scanner.Err()
}

// BannedIPResourceName returns the deterministic BannedIP object name for a policy and IP/CIDR.
func BannedIPResourceName(policyName, ip string) string {
	sum := sha256.Sum256([]byte(policyName + ":" + ip))
	suffix := hex.EncodeToString(sum[:6])
	prefix := policyName
	if len(prefix) > 240 {
		prefix = prefix[:240]
	}
	return fmt.Sprintf("%s-%s", prefix, suffix)
}

func bannedIPResourceName(policyName, ip string) string {
	return BannedIPResourceName(policyName, ip)
}

func (t *PodTailer) ensureBannedIP(ctx context.Context, ip string, count int, now time.Time) error {
	return t.ensureBannedIPWithGeo(ctx, ip, count, now, GeoDecision{DurationMultiplier: 1})
}

func (t *PodTailer) ensureBannedIPWithGeo(ctx context.Context, ip string, count int, now time.Time, geo GeoDecision) error {
	name := BannedIPResourceName(t.Policy.Name, ip)
	key := types.NamespacedName{Name: name, Namespace: t.Policy.Namespace}

	var current v1alpha1.BannedIP
	getErr := t.Client.Get(ctx, key, &current)
	exists := getErr == nil
	if getErr != nil && !apierrors.IsNotFound(getErr) {
		return getErr
	}

	if !exists && t.Policy.Spec.MaxActiveBans > 0 {
		var existingList v1alpha1.BannedIPList
		if err := t.Client.List(ctx, &existingList,
			client.InNamespace(t.Policy.Namespace),
			client.MatchingFields{".spec.policyName": t.Policy.Name},
		); err != nil {
			return err
		}
		activeCount := int32(0)
		for _, item := range existingList.Items {
			if item.DeletionTimestamp.IsZero() {
				activeCount++
			}
		}
		if activeCount >= t.Policy.Spec.MaxActiveBans {
			metrics.MaxBansRejectedTotal.WithLabelValues(t.Policy.Namespace, t.Policy.Name).Inc()
			if t.Recorder != nil {
				t.Recorder.Eventf(
					t.Policy,
					corev1.EventTypeWarning,
					"MaxBansReached",
					"Skipped banning %s: maxActiveBans (%d) reached",
					ip,
					t.Policy.Spec.MaxActiveBans,
				)
			}
			if t.OnMaxBansReached != nil {
				t.OnMaxBansReached(ip, int(activeCount))
			}
			return fmt.Errorf("maxActiveBans (%d) reached for policy %s", t.Policy.Spec.MaxActiveBans, t.Policy.Name)
		}
	}

	banDuration, offenses, escalated := t.Window.NextBanDuration(
		ip,
		now,
		t.Policy.Spec.Threshold.BanDuration.Duration,
		t.Policy.Spec.Threshold.Increment,
	)
	if geo.Matched && geo.DurationMultiplier > 1 {
		mult := int64(geo.DurationMultiplier)
		var maxDur time.Duration
		if inc := t.Policy.Spec.Threshold.Increment; inc != nil && inc.MaxBanDuration.Duration > 0 {
			maxDur = inc.MaxBanDuration.Duration
		}
		if banDuration > time.Duration(math.MaxInt64/mult) {
			if maxDur > 0 {
				banDuration = maxDur
			} else {
				banDuration = time.Duration(math.MaxInt64)
			}
		} else {
			banDuration *= time.Duration(mult)
		}
		if maxDur > 0 && banDuration > maxDur {
			banDuration = maxDur
		}
	}
	expiresAt := metav1.NewTime(now.Add(banDuration))
	reason := fmt.Sprintf("%d matching log events within %s", count, t.Policy.Spec.Threshold.FindTime.Duration)
	if geo.Matched {
		if geo.InstantBan {
			reason = fmt.Sprintf("geo instant-ban (%s)", geo.Country)
		} else {
			reason = fmt.Sprintf("%s (geo: %s)", reason, geo.Country)
		}
	}
	if escalated {
		reason = fmt.Sprintf("%s (offense #%d, escalated to %s)", reason, offenses, banDuration)
	}

	if exists {
		// Preserve permanent manual bans (ExpiresAt == nil) instead of downgrading them to temporary bans.
		if current.Spec.ExpiresAt != nil || current.Spec.Source != v1alpha1.BanSourceManual {
			current.Spec.ExpiresAt = &expiresAt
		}
		current.Spec.Reason = reason
		if geo.Country != "" {
			current.Spec.Country = geo.Country
		}
		if offenses > current.Spec.OffenseCount {
			current.Spec.OffenseCount = offenses
		}
		if err := t.Client.Update(ctx, &current); err != nil {
			return err
		}
		if escalated {
			t.recordEscalation(ip, banDuration, offenses)
		}
		if t.OnOffenseRecorded != nil {
			t.OnOffenseRecorded(ctx)
		}
		return nil
	}

	ban := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: t.Policy.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "fail2kube",
				"fail2kube.io/policy":          t.Policy.Name,
			},
		},
		Spec: v1alpha1.BannedIPSpec{
			IP:           ip,
			PolicyName:   t.Policy.Name,
			ExpiresAt:    &expiresAt,
			Reason:       reason,
			OffenseCount: offenses,
			Source:       v1alpha1.BanSourceDetected,
			Country:      geo.Country,
		},
	}
	if err := t.Client.Create(ctx, ban); err != nil {
		return err
	}

	metrics.BansCreatedTotal.WithLabelValues(t.Policy.Namespace, t.Policy.Name, v1alpha1.BanSourceDetected).Inc()
	if escalated {
		t.recordEscalation(ip, banDuration, offenses)
	}
	if t.OnOffenseRecorded != nil {
		t.OnOffenseRecorded(ctx)
	}
	return nil
}

func (t *PodTailer) recordEscalation(ip string, banDuration time.Duration, offenses int32) {
	metrics.BansEscalatedTotal.WithLabelValues(t.Policy.Namespace, t.Policy.Name).Inc()
	if t.Recorder != nil {
		t.Recorder.Eventf(
			t.Policy,
			corev1.EventTypeWarning,
			"BanEscalated",
			"Escalated ban for %s to %s (offense #%d)",
			ip,
			banDuration,
			offenses,
		)
	}
}
