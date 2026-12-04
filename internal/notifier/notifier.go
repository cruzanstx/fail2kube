package notifier

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/cruzanstx/fail2kube/internal/metrics"
)

// EventType identifies the kind of fail2kube lifecycle event being reported.
type EventType string

const (
	EventBan            EventType = "ban"
	EventUnban          EventType = "unban"
	EventMaxBansReached EventType = "maxBansReached"
)

// ProviderType identifies the webhook or notification delivery provider.
type ProviderType string

const (
	ProviderGeneric  ProviderType = "generic"
	ProviderDiscord  ProviderType = "discord"
	ProviderSlack    ProviderType = "slack"
	ProviderNtfy     ProviderType = "ntfy"
	ProviderPushover ProviderType = "pushover"
)

const (
	// DefaultQueueSize is the bounded buffer capacity for pending notification events.
	DefaultQueueSize = 256
	// DefaultTimeout is the per-request HTTP timeout when TargetConfig.Timeout is unset.
	DefaultTimeout = 5 * time.Second
	// DefaultWorkers is the default number of concurrent delivery worker goroutines.
	DefaultWorkers = 2

	maxErrorBodyBytes = 4096
)

// Event carries the structured payload for a fail2kube notification.
type Event struct {
	Type          EventType  `json:"type"`
	Timestamp     time.Time  `json:"timestamp"`
	Namespace     string     `json:"namespace"`
	PolicyName    string     `json:"policyName"`
	IP            string     `json:"ip,omitempty"`
	Source        string     `json:"source,omitempty"`
	Reason        string     `json:"reason,omitempty"`
	OffenseCount  int32      `json:"offenseCount,omitempty"`
	ExpiresAt     *time.Time `json:"expiresAt,omitempty"`
	Mode          string     `json:"mode,omitempty"`
	Country       string     `json:"country,omitempty"`
	ActiveBans    int        `json:"activeBans,omitempty"`
	MaxActiveBans int        `json:"maxActiveBans,omitempty"`
}

// SecretRef references a Kubernetes Secret containing sensitive target credentials
// (webhook URL, bearer/API token, and/or user key) so secrets stay out of CR specs.
type SecretRef struct {
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	URLKey    string `json:"urlKey,omitempty"`
	TokenKey  string `json:"tokenKey,omitempty"`
	UserKey   string `json:"userKey,omitempty"`
}

// TargetConfig describes a single notification destination.
type TargetConfig struct {
	Name      string            `json:"name,omitempty"`
	Provider  ProviderType      `json:"provider"`
	URL       string            `json:"url,omitempty"`
	SecretRef *SecretRef        `json:"secretRef,omitempty"`
	Events    []EventType       `json:"events,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Timeout   time.Duration     `json:"timeout,omitempty"`
}

// MatchesEvent reports whether this target subscribes to eventType.
// An empty Events list subscribes to all event types.
func (t TargetConfig) MatchesEvent(eventType EventType) bool {
	if len(t.Events) == 0 {
		return true
	}
	for _, ev := range t.Events {
		if ev == eventType {
			return true
		}
	}
	return false
}

type resolvedCredentials struct {
	URL   string
	Token string
	User  string
}

type dispatchItem struct {
	event   Event
	targets []TargetConfig
}

// Option configures a Dispatcher.
type Option func(*Dispatcher)

// WithQueueSize sets the bounded event channel buffer size.
func WithQueueSize(size int) Option {
	return func(d *Dispatcher) {
		if size > 0 {
			d.queueSize = size
		}
	}
}

// WithWorkers sets the number of concurrent delivery worker goroutines.
func WithWorkers(n int) Option {
	return func(d *Dispatcher) {
		if n > 0 {
			d.workers = n
		}
	}
}

// WithHTTPClient sets the HTTP client used for outbound notification requests.
func WithHTTPClient(c *http.Client) Option {
	return func(d *Dispatcher) {
		if c != nil {
			d.httpClient = c
		}
	}
}

// WithDefaultTimeout sets the default per-request timeout used when TargetConfig.Timeout <= 0.
func WithDefaultTimeout(timeout time.Duration) Option {
	return func(d *Dispatcher) {
		if timeout > 0 {
			d.defaultTimeout = timeout
		}
	}
}

// Dispatcher asynchronously delivers fail2kube notifications to configured targets.
// It implements controller-runtime's manager.Runnable interface via Start(ctx).
type Dispatcher struct {
	reader         client.Reader
	httpClient     *http.Client
	queueSize      int
	workers        int
	defaultTimeout time.Duration
	queue          chan dispatchItem
}

// NewDispatcher creates a new async notification Dispatcher.
// reader is used to resolve TargetConfig.SecretRef values from Kubernetes Secrets.
func NewDispatcher(reader client.Reader, opts ...Option) *Dispatcher {
	d := &Dispatcher{
		reader:         reader,
		httpClient:     &http.Client{},
		queueSize:      DefaultQueueSize,
		workers:        DefaultWorkers,
		defaultTimeout: DefaultTimeout,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(d)
		}
	}
	d.queue = make(chan dispatchItem, d.queueSize)
	return d
}

// Start runs the background worker pool until ctx is cancelled, then waits for
// all workers to exit cleanly. Compatible with controller-runtime manager.Runnable.
func (d *Dispatcher) Start(ctx context.Context) error {
	logger := log.FromContext(ctx).WithName("notifier")
	logger.Info("starting notification dispatcher", "workers", d.workers, "queueSize", d.queueSize)

	var wg sync.WaitGroup
	wg.Add(d.workers)
	for i := 0; i < d.workers; i++ {
		go func() {
			defer wg.Done()
			d.worker(ctx)
		}()
	}

	<-ctx.Done()
	wg.Wait()
	logger.Info("notification dispatcher stopped")
	return nil
}

// Notify enqueues event for asynchronous delivery to targets without ever blocking.
// If the internal queue is full, the event is dropped and a warning is logged.
func (d *Dispatcher) Notify(event Event, targets []TargetConfig) {
	if len(targets) == 0 {
		return
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}

	item := dispatchItem{
		event:   cloneEvent(event),
		targets: cloneTargets(targets),
	}

	select {
	case d.queue <- item:
	default:
		log.Log.WithName("notifier").Info("WARNING: notification queue full, dropping event",
			"eventType", event.Type,
			"namespace", event.Namespace,
			"policy", event.PolicyName,
			"ip", event.IP,
		)
	}
}

func (d *Dispatcher) worker(ctx context.Context) {
	logger := log.FromContext(ctx).WithName("notifier")
	for {
		select {
		case <-ctx.Done():
			return
		case item := <-d.queue:
			for _, target := range item.targets {
				if ctx.Err() != nil {
					return
				}
				if !target.MatchesEvent(item.event.Type) {
					continue
				}
				if err := d.Send(ctx, item.event, target); err != nil {
					metrics.NotificationsSentTotal.WithLabelValues(
						item.event.Namespace,
						item.event.PolicyName,
						string(target.Provider),
						string(item.event.Type),
						"error",
					).Inc()
					logger.Error(err, "failed to deliver notification",
						"target", target.Name,
						"provider", target.Provider,
						"eventType", item.event.Type,
						"namespace", item.event.Namespace,
						"policy", item.event.PolicyName,
					)
				} else {
					metrics.NotificationsSentTotal.WithLabelValues(
						item.event.Namespace,
						item.event.PolicyName,
						string(target.Provider),
						string(item.event.Type),
						"success",
					).Inc()
				}
			}
		}
	}
}

// Send delivers a single event synchronously to target.
func (d *Dispatcher) Send(ctx context.Context, event Event, target TargetConfig) error {
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}

	creds, err := d.resolveCredentials(ctx, event.Namespace, target)
	if err != nil {
		return fmt.Errorf("resolve credentials for target %q: %w", target.Name, err)
	}

	timeout := target.Timeout
	if timeout <= 0 {
		timeout = d.defaultTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := buildProviderRequest(reqCtx, event, target, creds)
	if err != nil {
		return fmt.Errorf("build %s request for target %q: %w", target.Provider, target.Name, err)
	}

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("send %s request for target %q: %w", target.Provider, target.Name, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		bodyText := strings.TrimSpace(string(bodyBytes))
		if bodyText != "" {
			return fmt.Errorf("provider %s target %q returned HTTP %d: %s", target.Provider, target.Name, resp.StatusCode, bodyText)
		}
		return fmt.Errorf("provider %s target %q returned HTTP %d", target.Provider, target.Name, resp.StatusCode)
	}
	return nil
}

func (d *Dispatcher) resolveCredentials(ctx context.Context, defaultNamespace string, target TargetConfig) (resolvedCredentials, error) {
	creds := resolvedCredentials{
		URL: strings.TrimSpace(target.URL),
	}
	if target.SecretRef == nil {
		return creds, nil
	}
	if d.reader == nil {
		return creds, errors.New("secretRef specified but no Kubernetes reader is configured")
	}

	ref := target.SecretRef
	if strings.TrimSpace(ref.Name) == "" {
		return creds, errors.New("secretRef.name is required")
	}
	ns := strings.TrimSpace(ref.Namespace)
	if ns == "" {
		ns = defaultNamespace
	}
	if ns == "" {
		return creds, errors.New("secretRef namespace could not be determined")
	}

	var secret corev1.Secret
	if err := d.reader.Get(ctx, types.NamespacedName{Namespace: ns, Name: ref.Name}, &secret); err != nil {
		return creds, fmt.Errorf("get secret %s/%s: %w", ns, ref.Name, err)
	}

	if ref.URLKey != "" {
		val, err := readSecretKey(&secret, ref.URLKey)
		if err != nil {
			return creds, err
		}
		creds.URL = val
	}
	if ref.TokenKey != "" {
		val, err := readSecretKey(&secret, ref.TokenKey)
		if err != nil {
			return creds, err
		}
		creds.Token = val
	}
	if ref.UserKey != "" {
		val, err := readSecretKey(&secret, ref.UserKey)
		if err != nil {
			return creds, err
		}
		creds.User = val
	}

	return creds, nil
}

func readSecretKey(secret *corev1.Secret, key string) (string, error) {
	raw, ok := secret.Data[key]
	if !ok {
		return "", fmt.Errorf("key %q not found in secret %s/%s", key, secret.Namespace, secret.Name)
	}
	val := strings.TrimSpace(string(raw))
	if val == "" {
		return "", fmt.Errorf("key %q in secret %s/%s is empty", key, secret.Namespace, secret.Name)
	}
	return val, nil
}

func cloneEvent(ev Event) Event {
	if ev.ExpiresAt != nil {
		t := *ev.ExpiresAt
		ev.ExpiresAt = &t
	}
	return ev
}

func cloneTargets(targets []TargetConfig) []TargetConfig {
	out := make([]TargetConfig, len(targets))
	for i, t := range targets {
		cp := t
		if t.SecretRef != nil {
			ref := *t.SecretRef
			cp.SecretRef = &ref
		}
		if len(t.Events) > 0 {
			cp.Events = make([]EventType, len(t.Events))
			copy(cp.Events, t.Events)
		}
		if len(t.Headers) > 0 {
			cp.Headers = make(map[string]string, len(t.Headers))
			for k, v := range t.Headers {
				cp.Headers[k] = v
			}
		}
		out[i] = cp
	}
	return out
}
