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

// DetectionSpec configures how pod logs are parsed to detect offending client IPs.
// +kubebuilder:validation:XValidation:rule="(has(self.pattern) && size(self.pattern) > 0) || (has(self.patterns) && size(self.patterns) > 0) || (has(self.preset) && size(self.preset) > 0)",message="at least one of detection.pattern, detection.patterns, or detection.preset must be set"
type DetectionSpec struct {
	// ContainerName optionally restricts log tailing to a single container.
	// +optional
	ContainerName string `json:"containerName,omitempty"`

	// Pattern is a Go-compatible regex matching a failed attempt (Fail2Ban failregex).
	// Must contain a named capture group `(?P<ip>...)` unless IPField is set.
	// Optional when Patterns or Preset is specified.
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
	// +kubebuilder:validation:Enum="";sshd;nginx-http-auth;http-401;http-404-scan;postgres-auth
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
// +kubebuilder:validation:XValidation:rule="duration(self.threshold.banDuration) >= duration(self.threshold.findTime)",message="banDuration must be greater than or equal to findTime"
// +kubebuilder:validation:XValidation:rule="self.enforcement.mode in ['DryRun', 'NetworkPolicy', 'AdminNetworkPolicy'] || has(self.enforcement.targetRef)",message="enforcement.targetRef is required for L7 enforcement modes"
type BanPolicySpec struct {
	// Selector matches the pods whose logs will be watched.
	Selector metav1.LabelSelector `json:"selector"`

	Detection   DetectionSpec   `json:"detection"`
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
}

// BanPolicyStatus reports the observed runtime state of a BanPolicy jail.
type BanPolicyStatus struct {
	ObservedGeneration  int64              `json:"observedGeneration,omitempty"`
	ActiveBans          int32              `json:"activeBans,omitempty"`
	WatchedPods         int32              `json:"watchedPods,omitempty"`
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
