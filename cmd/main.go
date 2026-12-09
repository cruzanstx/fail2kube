package main

import (
	"flag"
	"os"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
	"github.com/cruzanstx/fail2kube/internal/blocklist"
	"github.com/cruzanstx/fail2kube/internal/controller"
	"github.com/cruzanstx/fail2kube/internal/enforcer"
	// Register Prometheus metrics on controller-runtime's registry.
	_ "github.com/cruzanstx/fail2kube/internal/metrics"
	"github.com/cruzanstx/fail2kube/internal/notifier"
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(v1alpha1.AddToScheme(scheme))
}

func main() {
	var metricsAddr string
	var probeAddr string
	var enableLeaderElection bool

	flag.StringVar(&metricsAddr, "metrics-bind-address", ":8080", "The address the metrics endpoint binds to (\"0\" to disable).")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false, "Enable leader election for controller manager.")

	opts := zap.Options{
		Development: false,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme: scheme,
		Metrics: metricsserver.Options{
			BindAddress: metricsAddr,
		},
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "fail2kube.io",
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	kubeClient, err := kubernetes.NewForConfig(mgr.GetConfig())
	if err != nil {
		setupLog.Error(err, "unable to create kubernetes clientset")
		os.Exit(1)
	}

	signalCtx := ctrl.SetupSignalHandler()

	enforcers := map[v1alpha1.EnforcementMode]enforcer.Enforcer{
		v1alpha1.EnforcementNetworkPolicy: &enforcer.NetworkPolicyEnforcer{
			Client: mgr.GetClient(),
			Scheme: mgr.GetScheme(),
		},
		v1alpha1.EnforcementIngressPolicy: &enforcer.IngressEnforcer{
			Client: mgr.GetClient(),
		},
		v1alpha1.EnforcementGatewayPolicy: &enforcer.GatewayEnforcer{
			Client: mgr.GetClient(),
		},
		v1alpha1.EnforcementAdminNetworkPolicy: &enforcer.AdminNetworkPolicyEnforcer{
			Client: mgr.GetClient(),
		},
	}

	dispatcher := notifier.NewDispatcher(mgr.GetClient())
	if err := mgr.Add(dispatcher); err != nil {
		setupLog.Error(err, "unable to add notification dispatcher to manager")
		os.Exit(1)
	}

	blocklistCache := controller.NewBlocklistCache(blocklist.NewSyncer(blocklist.WithReader(mgr.GetClient())))

	// Register BannedIPReconciler FIRST so the .spec.policyName cache field index
	// is installed before BanPolicyReconciler starts querying it.
	if err := (&controller.BannedIPReconciler{
		Client:     mgr.GetClient(),
		Scheme:     mgr.GetScheme(),
		Recorder:   mgr.GetEventRecorderFor("bannedip-controller"),
		Enforcers:  enforcers,
		Notifier:   dispatcher,
		Blocklists: blocklistCache,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "BannedIP")
		os.Exit(1)
	}

	if err := (&controller.BanPolicyReconciler{
		Client:     mgr.GetClient(),
		Scheme:     mgr.GetScheme(),
		KubeClient: kubeClient,
		Recorder:   mgr.GetEventRecorderFor("banpolicy-controller"),
		Enforcers:  enforcers,
		Notifier:   dispatcher,
		Blocklists: blocklistCache,
		RootCtx:    signalCtx,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "BanPolicy")
		os.Exit(1)
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("starting manager")
	if err := mgr.Start(signalCtx); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}
