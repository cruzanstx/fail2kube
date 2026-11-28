package detector

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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

// PodTailer streams logs from pods matched by a BanPolicy and creates BannedIP CRs on threshold breaches.
type PodTailer struct {
	KubeClient kubernetes.Interface
	Client     client.Client
	Policy     *v1alpha1.BanPolicy
	Extractor  *Extractor
	Window     *SlidingWindow
	Recorder   record.EventRecorder
}

// Run tails logs from podName until ctx is cancelled, reconnecting with exponential backoff on stream errors.
func (t *PodTailer) Run(ctx context.Context, podName string) {
	logger := log.FromContext(ctx).WithValues("policy", t.Policy.Name, "pod", podName)
	since := metav1.Now()
	backoff := time.Second

	for {
		if ctx.Err() != nil {
			return
		}

		connected, err := t.streamOnce(ctx, podName, &since)
		if ctx.Err() != nil {
			return
		}
		if connected {
			backoff = time.Second
		}
		if err != nil {
			logger.Error(err, "log stream ended; reconnecting", "backoff", backoff)
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

func (t *PodTailer) streamOnce(ctx context.Context, podName string, since *metav1.Time) (bool, error) {
	opts := &corev1.PodLogOptions{
		Container: t.Policy.Spec.Detection.ContainerName,
		Follow:    true,
		SinceTime: since,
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
		*since = metav1.NewTime(now)

		ip, ok := t.Extractor.ExtractIP(scanner.Text())
		if !ok {
			continue
		}
		metrics.LogMatchesTotal.WithLabelValues(t.Policy.Namespace, t.Policy.Name).Inc()

		if triggered, count := t.Window.Record(ip, now); triggered {
			if err := t.ensureBannedIP(ctx, ip, count, now); err != nil {
				log.FromContext(ctx).Error(err, "failed to create BannedIP", "ip", ip)
			}
		}
	}
	return true, scanner.Err()
}

func bannedIPResourceName(policyName, ip string) string {
	sum := sha256.Sum256([]byte(policyName + ":" + ip))
	suffix := hex.EncodeToString(sum[:6])
	prefix := policyName
	if len(prefix) > 240 {
		prefix = prefix[:240]
	}
	return fmt.Sprintf("%s-%s", prefix, suffix)
}

func (t *PodTailer) ensureBannedIP(ctx context.Context, ip string, count int, now time.Time) error {
	name := bannedIPResourceName(t.Policy.Name, ip)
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
			return fmt.Errorf("maxActiveBans (%d) reached for policy %s", t.Policy.Spec.MaxActiveBans, t.Policy.Name)
		}
	}

	banDuration, offenses, escalated := t.Window.NextBanDuration(
		ip,
		now,
		t.Policy.Spec.Threshold.BanDuration.Duration,
		t.Policy.Spec.Threshold.Increment,
	)
	expiresAt := metav1.NewTime(now.Add(banDuration))
	reason := fmt.Sprintf("%d matching log events within %s", count, t.Policy.Spec.Threshold.FindTime.Duration)
	if escalated {
		reason = fmt.Sprintf("%s (offense #%d, escalated to %s)", reason, offenses, banDuration)
	}

	if exists {
		// Preserve permanent manual bans (ExpiresAt == nil) instead of downgrading them to temporary bans.
		if current.Spec.ExpiresAt != nil || current.Spec.Source != v1alpha1.BanSourceManual {
			current.Spec.ExpiresAt = &expiresAt
		}
		current.Spec.Reason = reason
		if offenses > current.Spec.OffenseCount {
			current.Spec.OffenseCount = offenses
		}
		if err := t.Client.Update(ctx, &current); err != nil {
			return err
		}
		if escalated {
			t.recordEscalation(ip, banDuration, offenses)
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
		},
	}
	if err := t.Client.Create(ctx, ban); err != nil {
		return err
	}

	metrics.BansCreatedTotal.WithLabelValues(t.Policy.Namespace, t.Policy.Name, v1alpha1.BanSourceDetected).Inc()
	if escalated {
		t.recordEscalation(ip, banDuration, offenses)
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
