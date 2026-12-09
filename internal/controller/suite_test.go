package controller

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/kubernetes/fake"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
	"github.com/cruzanstx/fail2kube/internal/blocklist"
	"github.com/cruzanstx/fail2kube/internal/enforcer"
	"github.com/cruzanstx/fail2kube/internal/notifier"
)

var (
	testEnv              *envtest.Environment
	testScheme           = runtime.NewScheme()
	k8sClient            client.Client
	suiteCtx             context.Context
	testPolicyReconciler *BanPolicyReconciler
)

func TestMain(m *testing.M) {
	ctrl.SetLogger(zap.New(zap.UseDevMode(true)))

	utilruntime.Must(clientgoscheme.AddToScheme(testScheme))
	utilruntime.Must(corev1.AddToScheme(testScheme))
	utilruntime.Must(networkingv1.AddToScheme(testScheme))
	utilruntime.Must(v1alpha1.AddToScheme(testScheme))

	testEnv = &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "crd", "bases"),
			filepath.Join("testdata", "crds"),
		},
		ErrorIfCRDPathMissing: true,
	}

	cfg, err := testEnv.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to start envtest: %v\n", err)
		os.Exit(1)
	}

	k8sClient, err = client.New(cfg, client.Options{Scheme: testScheme})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create direct k8s client: %v\n", err)
		_ = testEnv.Stop()
		os.Exit(1)
	}

	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme: testScheme,
		Metrics: metricsserver.Options{
			BindAddress: "0",
		},
		HealthProbeBindAddress: "0",
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create manager: %v\n", err)
		_ = testEnv.Stop()
		os.Exit(1)
	}

	var mgrCancel context.CancelFunc
	suiteCtx, mgrCancel = context.WithCancel(context.Background())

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
		fmt.Fprintf(os.Stderr, "failed to add notification dispatcher: %v\n", err)
		mgrCancel()
		_ = testEnv.Stop()
		os.Exit(1)
	}

	blocklistCache := NewBlocklistCache(blocklist.NewSyncer(blocklist.WithReader(mgr.GetClient())))

	// Register BannedIPReconciler first so the .spec.policyName field index is installed
	// before BanPolicyReconciler starts querying it.
	if err := (&BannedIPReconciler{
		Client:     mgr.GetClient(),
		Scheme:     mgr.GetScheme(),
		Recorder:   mgr.GetEventRecorderFor("bannedip-controller"),
		Enforcers:  enforcers,
		Notifier:   dispatcher,
		Blocklists: blocklistCache,
	}).SetupWithManager(mgr); err != nil {
		fmt.Fprintf(os.Stderr, "failed to setup BannedIPReconciler: %v\n", err)
		mgrCancel()
		_ = testEnv.Stop()
		os.Exit(1)
	}

	testPolicyReconciler = &BanPolicyReconciler{
		Client:     mgr.GetClient(),
		Scheme:     mgr.GetScheme(),
		KubeClient: fake.NewSimpleClientset(),
		Recorder:   mgr.GetEventRecorderFor("banpolicy-controller"),
		Enforcers:  enforcers,
		Notifier:   dispatcher,
		Blocklists: blocklistCache,
		RootCtx:    suiteCtx,
	}
	if err := testPolicyReconciler.SetupWithManager(mgr); err != nil {
		fmt.Fprintf(os.Stderr, "failed to setup BanPolicyReconciler: %v\n", err)
		mgrCancel()
		_ = testEnv.Stop()
		os.Exit(1)
	}

	mgrDone := make(chan error, 1)
	go func() {
		mgrDone <- mgr.Start(suiteCtx)
	}()

	syncCtx, syncCancel := context.WithTimeout(suiteCtx, 30*time.Second)
	synced := mgr.GetCache().WaitForCacheSync(syncCtx)
	syncCancel()
	if !synced {
		fmt.Fprintf(os.Stderr, "timed out waiting for manager cache sync\n")
		mgrCancel()
		_ = testEnv.Stop()
		os.Exit(1)
	}

	code := m.Run()

	mgrCancel()
	select {
	case err := <-mgrDone:
		if err != nil {
			fmt.Fprintf(os.Stderr, "manager exited with error: %v\n", err)
		}
	case <-time.After(10 * time.Second):
		fmt.Fprintf(os.Stderr, "timed out waiting for manager to stop\n")
	}

	if err := testEnv.Stop(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to stop envtest: %v\n", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func createTestNamespace(t *testing.T, prefix string) string {
	t.Helper()
	ns := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: prefix + "-",
		},
	}
	if err := k8sClient.Create(suiteCtx, ns); err != nil {
		t.Fatalf("create namespace %s: %v", prefix, err)
	}
	t.Cleanup(func() {
		_ = k8sClient.Delete(context.Background(), ns)
	})
	return ns.Name
}

func eventually(t *testing.T, timeout, interval time.Duration, desc string, cond func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		lastErr = cond()
		if lastErr == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("condition %q not met within %s: %v", desc, timeout, lastErr)
		}
		time.Sleep(interval)
	}
}

func consistently(t *testing.T, duration, interval time.Duration, desc string, cond func() error) {
	t.Helper()
	deadline := time.Now().Add(duration)
	for {
		if err := cond(); err != nil {
			t.Fatalf("condition %q violated: %v", desc, err)
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(interval)
	}
}
