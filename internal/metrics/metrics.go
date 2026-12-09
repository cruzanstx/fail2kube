package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

var (
	// LogMatchesTotal counts log lines matching a BanPolicy's detection rules.
	LogMatchesTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "fail2kube_log_matches_total",
			Help: "Total number of pod log lines matching a BanPolicy detection filter.",
		},
		[]string{"namespace", "policy"},
	)

	// BansCreatedTotal counts BannedIP objects created or extended, labeled by source ("detected" or "manual").
	BansCreatedTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "fail2kube_bans_created_total",
			Help: "Total number of IP bans created.",
		},
		[]string{"namespace", "policy", "source"},
	)

	// BansEscalatedTotal counts bans whose duration was escalated via bantime.increment / recidive.
	BansEscalatedTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "fail2kube_bans_escalated_total",
			Help: "Total number of IP bans escalated for repeat offenses.",
		},
		[]string{"namespace", "policy"},
	)

	// BansExpiredTotal counts BannedIP objects automatically deleted upon TTL expiration.
	BansExpiredTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "fail2kube_bans_expired_total",
			Help: "Total number of IP bans expired and removed.",
		},
		[]string{"namespace", "policy"},
	)

	// MaxBansRejectedTotal counts ban attempts rejected because maxActiveBans was reached.
	MaxBansRejectedTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "fail2kube_max_bans_rejected_total",
			Help: "Total number of ban creations skipped because maxActiveBans was reached.",
		},
		[]string{"namespace", "policy"},
	)

	// ActiveBans tracks the current number of active BannedIP resources per BanPolicy.
	ActiveBans = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "fail2kube_active_bans",
			Help: "Current number of active BannedIP resources for a BanPolicy.",
		},
		[]string{"namespace", "policy"},
	)

	// WatchedPods tracks the current number of pods being log-tailed per BanPolicy.
	WatchedPods = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "fail2kube_watched_pods",
			Help: "Current number of pods being watched by a BanPolicy.",
		},
		[]string{"namespace", "policy"},
	)

	// NetworkPolicyConflicts tracks the number of conflicting NetworkPolicies detected per BanPolicy.
	NetworkPolicyConflicts = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "fail2kube_networkpolicy_conflicts",
			Help: "Current number of overlapping allow-all NetworkPolicies conflicting with a BanPolicy.",
		},
		[]string{"namespace", "policy"},
	)

	// GeoMatchesTotal counts log matches where reactive geofencing matched a denied/non-allowed country.
	GeoMatchesTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "fail2kube_geo_matches_total",
			Help: "Total number of log matches that triggered a geofencing country rule.",
		},
		[]string{"namespace", "policy", "country"},
	)

	// RecidiveTriggersTotal counts cross-jail recidive escalations triggered by a recidive BanPolicy.
	RecidiveTriggersTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "fail2kube_recidive_triggers_total",
			Help: "Total number of cross-jail recidive ban escalations triggered.",
		},
		[]string{"namespace", "policy"},
	)

	// NotificationsSentTotal counts outbound webhook/notification delivery attempts by provider, event, and status.
	NotificationsSentTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "fail2kube_notifications_sent_total",
			Help: "Total number of outbound notifications dispatched.",
		},
		[]string{"namespace", "policy", "provider", "event", "status"},
	)

	// BlocklistCIDRs tracks the current number of active blocklist CIDRs loaded per BanPolicy.
	BlocklistCIDRs = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "fail2kube_blocklist_cidrs",
			Help: "Current number of active blocklist CIDRs loaded for a BanPolicy.",
		},
		[]string{"namespace", "policy"},
	)

	// BlocklistSyncErrorsTotal counts blocklist source sync failures per BanPolicy and source.
	BlocklistSyncErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "fail2kube_blocklist_sync_errors_total",
			Help: "Total number of blocklist source sync errors.",
		},
		[]string{"namespace", "policy", "source"},
	)
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		LogMatchesTotal,
		BansCreatedTotal,
		BansEscalatedTotal,
		BansExpiredTotal,
		MaxBansRejectedTotal,
		ActiveBans,
		WatchedPods,
		NetworkPolicyConflicts,
		GeoMatchesTotal,
		RecidiveTriggersTotal,
		NotificationsSentTotal,
		BlocklistCIDRs,
		BlocklistSyncErrorsTotal,
	)
}
