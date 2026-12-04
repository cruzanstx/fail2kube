package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// BanSourceDetected indicates the BannedIP was created automatically by the log detector.
	BanSourceDetected = "detected"
	// BanSourceManual indicates the BannedIP was created manually by an operator or user.
	BanSourceManual = "manual"
	// BanSourceRecidive indicates the BannedIP was created by a cross-jail recidive BanPolicy.
	BanSourceRecidive = "recidive"
)

// BannedIPSpec defines an active or permanent IP ban associated with a BanPolicy.
// +kubebuilder:validation:XValidation:rule="self.ip == oldSelf.ip",message="ip is immutable; create a new BannedIP instead"
type BannedIPSpec struct {
	// IP is the banned IPv4/IPv6 address or CIDR (normalized to /32 or /128 by the enforcer).
	// +kubebuilder:validation:MinLength=3
	IP string `json:"ip"`

	// PolicyName is the BanPolicy in the same namespace that owns this ban.
	// +kubebuilder:validation:MinLength=1
	PolicyName string `json:"policyName"`

	// ExpiresAt is the UTC timestamp when this ban should be lifted.
	// If omitted (nil), the ban is permanent until deleted manually (Fail2Ban bantime = -1).
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`

	// Reason summarizes why the IP was banned (e.g. "5 failed logins in 2m").
	// +optional
	Reason string `json:"reason,omitempty"`

	// OffenseCount tracks how many times this IP has been banned within the recidive window.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=1
	// +optional
	OffenseCount int32 `json:"offenseCount,omitempty"`

	// Source indicates whether this ban was created automatically ("detected"), manually ("manual"),
	// or by a cross-jail recidive policy ("recidive").
	// +kubebuilder:validation:Enum=detected;manual;recidive
	// +kubebuilder:default=manual
	// +optional
	Source string `json:"source,omitempty"`

	// Country optionally records the ISO-3166 alpha-2 country code resolved for the banned IP.
	// +optional
	Country string `json:"country,omitempty"`
}

// BannedIPStatus reports whether the ban has been applied to the enforcement backend.
type BannedIPStatus struct {
	Enforced   bool               `json:"enforced,omitempty"`
	EnforcedAt *metav1.Time       `json:"enforcedAt,omitempty"`
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// BannedIP is the Schema for the bannedips API.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=bip
// +kubebuilder:printcolumn:name="IP",type=string,JSONPath=`.spec.ip`
// +kubebuilder:printcolumn:name="Policy",type=string,JSONPath=`.spec.policyName`
// +kubebuilder:printcolumn:name="Source",type=string,JSONPath=`.spec.source`
// +kubebuilder:printcolumn:name="Offenses",type=integer,JSONPath=`.spec.offenseCount`
// +kubebuilder:printcolumn:name="Enforced",type=boolean,JSONPath=`.status.enforced`
// +kubebuilder:printcolumn:name="Expires",type=string,JSONPath=`.spec.expiresAt`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type BannedIP struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   BannedIPSpec   `json:"spec,omitempty"`
	Status BannedIPStatus `json:"status,omitempty"`
}

// BannedIPList contains a list of BannedIP.
// +kubebuilder:object:root=true
type BannedIPList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []BannedIP `json:"items"`
}

func init() {
	SchemeBuilder.Register(&BannedIP{}, &BannedIPList{})
}
