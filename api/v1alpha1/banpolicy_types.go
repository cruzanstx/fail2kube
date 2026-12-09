package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// EnforcementMode defines how active bans are enforced.
// +kubebuilder:validation:Enum=DryRun;NetworkPolicy;IngressPolicy;GatewayPolicy;AdminNetworkPolicy
type EnforcementMode string

const (
	EnforcementDryRun             EnforcementMode = "DryRun"
	EnforcementNetworkPolicy      EnforcementMode = "NetworkPolicy"
	EnforcementIngressPolicy      EnforcementMode = "IngressPolicy"
	EnforcementGatewayPolicy      EnforcementMode = "GatewayPolicy"
	EnforcementAdminNetworkPolicy EnforcementMode = "AdminNetworkPolicy"

	// DefaultIngressDenylistAnnotation is the default Ingress annotation updated by IngressEnforcer.
	DefaultIngressDenylistAnnotation = "nginx.ingress.kubernetes.io/denylist-source-range"

	// DefaultAdminNetworkPolicyPriority is the default priority (0..1000) for managed AdminNetworkPolicy resources.
	DefaultAdminNetworkPolicyPriority int32 = 50
)

// GeoSpec configures reactive geofencing evaluation for matched log lines and client IPs.
type GeoSpec struct {
	// CountryField optionally specifies a JSON log key (or dot-separated path) carrying a
	// 2-letter ISO-3166 country code (e.g. "cf_ipcountry", "country_code", "headers.cf-ipcountry").
	// +optional
	CountryField string `json:"countryField,omitempty"`

	// CountryRegex optionally extracts a 2-letter country code from non-JSON log lines
	// using a named capture group `(?P<country>...)`.
	// +optional
	CountryRegex string `json:"countryRegex,omitempty"`

	// MMDBPath optionally specifies the path to a local MaxMind GeoLite2-Country or
	// DB-IP Country Lite .mmdb file mounted in the controller container.
	// +optional
	MMDBPath string `json:"mmdbPath,omitempty"`

	// DenyCountries lists ISO-3166 alpha-2 country codes (case-insensitive) that trigger a geo match.
	// +optional
	DenyCountries []string `json:"denyCountries,omitempty"`

	// AllowCountries lists ISO-3166 alpha-2 country codes (case-insensitive) permitted without
	// triggering a geo match. When non-empty, any resolved country not in AllowCountries triggers a match.
	// +optional
	AllowCountries []string `json:"allowCountries,omitempty"`

	// InstantBan triggers an immediate 1-strike ban when a geo match occurs.
	// +optional
	InstantBan bool `json:"instantBan,omitempty"`

	// BanDurationMultiplier scales the ban duration when a geo match occurs.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=1
	// +optional
	BanDurationMultiplier int32 `json:"banDurationMultiplier,omitempty"`
}

// RecidiveSpec configures cross-jail recidive mode, watching BannedIP events from source
// BanPolicies instead of tailing pod logs.
type RecidiveSpec struct {
	// Enabled activates cross-jail recidive mode for this BanPolicy.
	Enabled bool `json:"enabled"`

	// SourcePolicies optionally restricts tracking to specific policies ("policyName" in the
	// same namespace or "namespace/policyName" for cross-namespace policies). When empty, all
	// policies in the same namespace except self and ExcludePolicies are tracked.
	// +optional
	SourcePolicies []string `json:"sourcePolicies,omitempty"`

	// ExcludePolicies optionally excludes specific policies ("policyName" or "namespace/policyName").
	// +optional
	ExcludePolicies []string `json:"excludePolicies,omitempty"`

	// IgnoreManualBans skips BannedIP objects with source=="manual" when true.
	// +kubebuilder:default=true
	// +optional
	IgnoreManualBans *bool `json:"ignoreManualBans,omitempty"`
}

// NotificationSecretRef references a Kubernetes Secret containing sensitive notification credentials.
type NotificationSecretRef struct {
	// Name is the name of the Kubernetes Secret.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// Namespace optionally overrides the BanPolicy namespace when reading the Secret.
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// URLKey is the Secret data key containing the webhook URL.
	// +optional
	URLKey string `json:"urlKey,omitempty"`

	// TokenKey is the Secret data key containing an API or bearer token.
	// +optional
	TokenKey string `json:"tokenKey,omitempty"`

	// UserKey is the Secret data key containing a user key (e.g. Pushover user key).
	// +optional
	UserKey string `json:"userKey,omitempty"`
}

// NotificationSpec configures an outbound webhook or notification target for a BanPolicy.
type NotificationSpec struct {
	// Name optionally identifies this notification target in logs and metrics.
	// +optional
	Name string `json:"name,omitempty"`

	// Provider selects the notification payload format and delivery backend.
	// +kubebuilder:validation:Enum=generic;discord;slack;ntfy;pushover
	Provider string `json:"provider"`

	// URL is the destination webhook URL (optional when provided via SecretRef.URLKey).
	// +optional
	URL string `json:"url,omitempty"`

	// SecretRef optionally loads credentials (URL, token, user key) from a Kubernetes Secret.
	// +optional
	SecretRef *NotificationSecretRef `json:"secretRef,omitempty"`

	// Events optionally filters which lifecycle events trigger this target.
	// When omitted, all events ("ban", "unban", "maxBansReached") are delivered.
	// +kubebuilder:validation:items:Enum=ban;unban;maxBansReached
	// +optional
	Events []string `json:"events,omitempty"`

	// Headers optionally adds custom HTTP headers to outbound notification requests.
	// +optional
	Headers map[string]string `json:"headers,omitempty"`

	// Timeout optionally overrides the per-request HTTP timeout (default "5s").
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Format=duration
	// +optional
	Timeout metav1.Duration `json:"timeout,omitempty"`
}

// BlocklistConfigMapRef references a Kubernetes ConfigMap key containing a newline-delimited CIDR list.
type BlocklistConfigMapRef struct {
	// Name is the name of the Kubernetes ConfigMap.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// Namespace optionally overrides the BanPolicy namespace when reading the ConfigMap.
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// Key is the ConfigMap data key containing the IP/CIDR list.
	// +kubebuilder:validation:MinLength=1
	Key string `json:"key"`
}

// BlocklistSourceSpec configures a static or curated threat-feed blocklist source.
// +kubebuilder:validation:XValidation:rule="((has(self.preset) && size(self.preset) > 0) ? 1 : 0) + ((has(self.url) && size(self.url) > 0) ? 1 : 0) + (has(self.configMapRef) ? 1 : 0) == 1",message="exactly one of preset, url, or configMapRef must be specified"
type BlocklistSourceSpec struct {
	// Name optionally identifies this blocklist source in logs and metrics.
	// +optional
	Name string `json:"name,omitempty"`

	// Preset selects a built-in curated threat-feed URL.
	// +kubebuilder:validation:Enum="";spamhaus-drop;spamhaus-dropv6;tor-exit;firehol-l1
	// +optional
	Preset string `json:"preset,omitempty"`

	// URL is an HTTP(S) endpoint returning a newline-delimited IP/CIDR list.
	// +kubebuilder:validation:MaxLength=2048
	// +optional
	URL string `json:"url,omitempty"`

	// ConfigMapRef reads a newline-delimited IP/CIDR list from a Kubernetes ConfigMap.
	// +optional
	ConfigMapRef *BlocklistConfigMapRef `json:"configMapRef,omitempty"`

	// RefreshInterval controls how often this blocklist source is re-synced (default "6h").
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Format=duration
	// +kubebuilder:default="6h"
	// +optional
	RefreshInterval metav1.Duration `json:"refreshInterval,omitempty"`

	// MaxCIDRs caps the maximum number of CIDRs accepted from this source (default 2000).
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=2000
	// +optional
	MaxCIDRs int32 `json:"maxCIDRs,omitempty"`

	// Headers optionally adds custom HTTP headers when fetching a remote URL.
	// +optional
	Headers map[string]string `json:"headers,omitempty"`

	// Timeout optionally overrides the per-source fetch timeout (default "15s").
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Format=duration
	// +optional
	Timeout metav1.Duration `json:"timeout,omitempty"`
}

// StateCheckpointSpec configures optional ConfigMap persistence for restart-resilient offense history.
type StateCheckpointSpec struct {
	// Enabled persists repeat-offense history to a ConfigMap so bantime.increment survives controller restarts.
	Enabled bool `json:"enabled"`

	// ConfigMapName optionally overrides the checkpoint ConfigMap name (defaults to "fail2kube-state-<policy>").
	// +optional
	ConfigMapName string `json:"configMapName,omitempty"`

	// MaxEntries caps the number of offense records persisted in the ConfigMap (default 5000).
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=5000
	// +optional
	MaxEntries int32 `json:"maxEntries,omitempty"`
}

// BanHistoryEntry records a single ban lifecycle event in BanPolicy.status.recentBans.
type BanHistoryEntry struct {
	IP           string       `json:"ip"`
	Source       string       `json:"source,omitempty"`
	Country      string       `json:"country,omitempty"`
	OffenseCount int32        `json:"offenseCount,omitempty"`
	BannedAt     metav1.Time  `json:"bannedAt"`
	ExpiresAt    *metav1.Time `json:"expiresAt,omitempty"`
	UnbannedAt   *metav1.Time `json:"unbannedAt,omitempty"`
	Reason       string       `json:"reason,omitempty"`
}

// DetectionSpec configures how pod logs are parsed to detect offending client IPs.
type DetectionSpec struct {
	// ContainerName optionally restricts log tailing to a single container.
	// +optional
	ContainerName string `json:"containerName,omitempty"`

	// Pattern is a Go-compatible regex matching a failed attempt (Fail2Ban failregex).
	// Must contain a named capture group `(?P<ip>...)` unless IPField is set.
	// Optional when Patterns, Preset, or Recidive is specified.
	// +optional
	Pattern string `json:"pattern,omitempty"`

	// Patterns lists multiple Go-compatible failregex patterns; a match on any pattern counts.
	// Each pattern must contain `(?P<ip>...)` unless IPField is set.
	// +optional
	Patterns []string `json:"patterns,omitempty"`

	// IgnorePatterns lists Go-compatible regexes (Fail2Ban ignoreregex); lines matching
	// any ignore pattern are skipped before failregex evaluation.
	// +optional
	IgnorePatterns []string `json:"ignorePatterns,omitempty"`

	// Preset selects a built-in Fail2Ban filter preset providing default failregex
	// and ignoreregex patterns. Can be combined with custom Pattern/Patterns/IgnorePatterns.
	// +kubebuilder:validation:Enum="";envoy-401;gitea;home-assistant;http-401;http-404-scan;jellyfin;keycloak;nginx-botsearch;nginx-http-auth;postgres-auth;sshd;traefik-auth;vaultwarden;wordpress
	// +optional
	Preset string `json:"preset,omitempty"`

	// IPField optionally specifies a JSON log key (e.g. "remote_addr" or "x_forwarded_for")
	// instead of regex capture group extraction.
	// +optional
	IPField string `json:"ipField,omitempty"`

	// TrustedProxyHops controls how many right-most hops to strip when parsing
	// comma-separated X-Forwarded-For values (0 = use raw IP).
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:default=0
	// +optional
	TrustedProxyHops int32 `json:"trustedProxyHops,omitempty"`

	// Geo optionally configures reactive geofencing (country extraction, MMDB lookup,
	// instant-ban, and ban duration scaling) for matched log lines.
	// +optional
	Geo *GeoSpec `json:"geo,omitempty"`

	// Recidive optionally configures cross-jail recidive mode, escalating repeat offenders
	// banned across one or more source BanPolicies without tailing pod logs.
	// +optional
	Recidive *RecidiveSpec `json:"recidive,omitempty"`
}

// BanIncrementSpec configures Fail2Ban-style bantime.increment / recidive escalation
// for repeat offenders within a sliding recidive window.
type BanIncrementSpec struct {
	// Enabled turns on progressive ban duration escalation for repeat offenders.
	Enabled bool `json:"enabled"`

	// Multiplier scales the ban duration exponentially on repeat offenses:
	// banDuration * Multiplier^(offenseCount - 1).
	// +kubebuilder:validation:Minimum=2
	// +kubebuilder:default=2
	// +optional
	Multiplier int32 `json:"multiplier,omitempty"`

	// MaxBanDuration caps the escalated ban duration (e.g. "24h").
	// If unset or 0s, escalated bans are uncapped.
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Format=duration
	// +optional
	MaxBanDuration metav1.Duration `json:"maxBanDuration,omitempty"`

	// RecidiveWindow defines how long past offenses are remembered for escalation (default "24h").
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Format=duration
	// +kubebuilder:default="24h"
	// +optional
	RecidiveWindow metav1.Duration `json:"recidiveWindow,omitempty"`
}

// ThresholdSpec configures Fail2Ban retry counting, ban duration, and optional escalation.
type ThresholdSpec struct {
	// MaxRetry is the number of matches within FindTime that triggers a ban.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=5
	MaxRetry int32 `json:"maxRetry"`

	// FindTime is the sliding window for counting retries (e.g. "5m").
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Format=duration
	FindTime metav1.Duration `json:"findTime"`

	// BanDuration is how long an IP stays banned on first offense (e.g. "1h").
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Format=duration
	BanDuration metav1.Duration `json:"banDuration"`

	// Increment optionally enables Fail2Ban-style progressive bantime escalation
	// for repeat offenders (recidive).
	// +optional
	Increment *BanIncrementSpec `json:"increment,omitempty"`
}

// EnforcementSpec selects how bans are enforced in Kubernetes.
type EnforcementSpec struct {
	// Mode selects the enforcement backend.
	// +kubebuilder:default=DryRun
	Mode EnforcementMode `json:"mode"`

	// TargetPodSelector overrides Selector when enforcement targets different pods
	// than log detection (e.g. tailing app logs, blocking at ingress controller pods).
	// +optional
	TargetPodSelector *metav1.LabelSelector `json:"targetPodSelector,omitempty"`

	// TargetRef references an Ingress, Gateway, or Policy resource for L7 modes.
	// +optional
	TargetRef *ObjectRef `json:"targetRef,omitempty"`

	// IngressDenylistAnnotation specifies the annotation key on the target networking.k8s.io/v1
	// Ingress resource used to store comma-separated denied CIDRs when Mode is IngressPolicy.
	// +kubebuilder:default="nginx.ingress.kubernetes.io/denylist-source-range"
	// +optional
	IngressDenylistAnnotation string `json:"ingressDenylistAnnotation,omitempty"`

	// AdminNetworkPolicyPriority sets the evaluation priority (0..1000, lower runs first)
	// on the managed policy.networking.k8s.io/v1alpha1 AdminNetworkPolicy when Mode is AdminNetworkPolicy.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=1000
	// +kubebuilder:default=50
	// +optional
	AdminNetworkPolicyPriority *int32 `json:"adminNetworkPolicyPriority,omitempty"`
}

// ObjectRef identifies a Kubernetes object in the same or another namespace.
type ObjectRef struct {
	APIVersion string `json:"apiVersion,omitempty"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Namespace  string `json:"namespace,omitempty"`
}

// BanPolicySpec defines a Fail2Ban jail in Kubernetes.
// +kubebuilder:validation:XValidation:rule="(has(self.detection) && ((has(self.detection.pattern) && size(self.detection.pattern) > 0) || (has(self.detection.patterns) && size(self.detection.patterns) > 0) || (has(self.detection.preset) && size(self.detection.preset) > 0) || (has(self.detection.recidive) && self.detection.recidive.enabled))) || (has(self.blocklists) && size(self.blocklists) > 0)",message="at least one of detection.pattern, detection.patterns, detection.preset, detection.recidive.enabled, or blocklists must be set"
// +kubebuilder:validation:XValidation:rule="duration(self.threshold.banDuration) >= duration(self.threshold.findTime)",message="banDuration must be greater than or equal to findTime"
// +kubebuilder:validation:XValidation:rule="self.enforcement.mode in ['DryRun', 'NetworkPolicy', 'AdminNetworkPolicy'] || has(self.enforcement.targetRef)",message="enforcement.targetRef is required for L7 enforcement modes"
type BanPolicySpec struct {
	// Selector matches the pods whose logs will be watched.
	Selector metav1.LabelSelector `json:"selector"`

	// Detection configures reactive log or recidive detection. Optional when Blocklists is set.
	// +optional
	Detection   DetectionSpec   `json:"detection,omitempty"`
	Threshold   ThresholdSpec   `json:"threshold"`
	Enforcement EnforcementSpec `json:"enforcement"`

	// Allowlist contains IPs or CIDRs that must never be banned (Fail2Ban ignoreip).
	// +optional
	Allowlist []string `json:"allowlist,omitempty"`

	// MaxActiveBans caps simultaneous bans for this policy to limit blast radius.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=100
	// +optional
	MaxActiveBans int32 `json:"maxActiveBans,omitempty"`

	// Notifications optionally configures webhook and alerting targets for ban lifecycle events.
	// +optional
	Notifications []NotificationSpec `json:"notifications,omitempty"`

	// Blocklists optionally configures curated threat feeds or ConfigMap CIDR lists to enforce alongside reactive bans.
	// +kubebuilder:validation:MaxItems=32
	// +optional
	Blocklists []BlocklistSourceSpec `json:"blocklists,omitempty"`

	// BlocklistMaxCIDRs caps the total merged CIDRs across all configured Blocklists (default 5000).
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=5000
	// +optional
	BlocklistMaxCIDRs int32 `json:"blocklistMaxCIDRs,omitempty"`

	// StateCheckpoint optionally persists repeat-offense history to a ConfigMap across controller restarts.
	// +optional
	StateCheckpoint *StateCheckpointSpec `json:"stateCheckpoint,omitempty"`

	// MaxBanHistory caps the number of recent ban lifecycle entries retained in status.recentBans (default 20).
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	// +kubebuilder:default=20
	// +optional
	MaxBanHistory int32 `json:"maxBanHistory,omitempty"`
}

// BanPolicyStatus reports the observed runtime state of a BanPolicy jail.
type BanPolicyStatus struct {
	ObservedGeneration  int64              `json:"observedGeneration,omitempty"`
	ActiveBans          int32              `json:"activeBans,omitempty"`
	WatchedPods         int32              `json:"watchedPods,omitempty"`
	BlocklistCIDRs      int32              `json:"blocklistCIDRs,omitempty"`
	BlocklistSyncedAt   *metav1.Time       `json:"blocklistSyncedAt,omitempty"`
	RecentBans          []BanHistoryEntry  `json:"recentBans,omitempty"`
	ConflictingPolicies []string           `json:"conflictingPolicies,omitempty"`
	Conditions          []metav1.Condition `json:"conditions,omitempty"`
}

// BanPolicy is the Schema for the banpolicies API.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=bp
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.enforcement.mode`
// +kubebuilder:printcolumn:name="Watched Pods",type=integer,JSONPath=`.status.watchedPods`
// +kubebuilder:printcolumn:name="Active Bans",type=integer,JSONPath=`.status.activeBans`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type BanPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   BanPolicySpec   `json:"spec,omitempty"`
	Status BanPolicyStatus `json:"status,omitempty"`
}

// BanPolicyList contains a list of BanPolicy.
// +kubebuilder:object:root=true
type BanPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []BanPolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(&BanPolicy{}, &BanPolicyList{})
}
