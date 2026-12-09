package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
)

func newTestApp(t *testing.T, now time.Time, objs ...client.Object) (*App, client.Client, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	fakeClient := fake.NewClientBuilder().
		WithScheme(buildScheme()).
		WithObjects(objs...).
		Build()

	var stdout, stderr bytes.Buffer
	app := &App{
		ClientFactory: func(_, _ string) (client.Client, string, error) {
			return fakeClient, "default", nil
		},
		Stdout: &stdout,
		Stderr: &stderr,
		Now:    func() time.Time { return now },
	}
	return app, fakeClient, &stdout, &stderr
}

func makePolicy(ns, name string, mode v1alpha1.EnforcementMode, watched, active int32, ready metav1.ConditionStatus, conflicts []string) *v1alpha1.BanPolicy {
	var conds []metav1.Condition
	if ready != "" {
		conds = append(conds, metav1.Condition{
			Type:   "Ready",
			Status: ready,
			Reason: "Watching",
		})
	}
	return &v1alpha1.BanPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ns,
		},
		Spec: v1alpha1.BanPolicySpec{
			Enforcement: v1alpha1.EnforcementSpec{Mode: mode},
		},
		Status: v1alpha1.BanPolicyStatus{
			WatchedPods:         watched,
			ActiveBans:          active,
			ConflictingPolicies: conflicts,
			Conditions:          conds,
		},
	}
}

func makeBannedIP(ns, name, policy, ip, source string, offenses int32, created time.Time, expires *time.Time) *v1alpha1.BannedIP {
	var exp *metav1.Time
	if expires != nil {
		t := metav1.NewTime(*expires)
		exp = &t
	}
	return &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			Namespace:         ns,
			CreationTimestamp: metav1.NewTime(created),
		},
		Spec: v1alpha1.BannedIPSpec{
			IP:           ip,
			PolicyName:   policy,
			Source:       source,
			OffenseCount: offenses,
			ExpiresAt:    exp,
		},
	}
}

func TestStatusOverviewAndSinglePolicy(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 0, 0, 0, time.UTC)
	exp := now.Add(30 * time.Minute)

	p1 := makePolicy("default", "sshd", v1alpha1.EnforcementNetworkPolicy, 3, 2, metav1.ConditionTrue, []string{"allow-all-ingress"})
	p2 := makePolicy("prod", "nginx", v1alpha1.EnforcementIngressPolicy, 5, 1, metav1.ConditionFalse, nil)
	b1 := makeBannedIP("default", "sshd-aaa", "sshd", "203.0.113.10/32", v1alpha1.BanSourceDetected, 2, now.Add(-10*time.Minute), &exp)
	b2 := makeBannedIP("default", "sshd-bbb", "sshd", "198.51.100.5/32", v1alpha1.BanSourceManual, 1, now.Add(-2*time.Hour), nil)
	bOther := makeBannedIP("default", "other-ccc", "other", "192.0.2.1/32", v1alpha1.BanSourceManual, 1, now.Add(-5*time.Minute), nil)

	t.Run("namespace table overview", func(t *testing.T) {
		app, _, stdout, _ := newTestApp(t, now, p1, p2, b1, b2)
		if err := app.Run(context.Background(), []string{"status"}); err != nil {
			t.Fatalf("status failed: %v", err)
		}
		out := stdout.String()
		for _, want := range []string{"NAME", "MODE", "WATCHED PODS", "ACTIVE BANS", "READY", "CONFLICTS", "sshd", "NetworkPolicy", "allow-all-ingress"} {
			if !strings.Contains(out, want) {
				t.Errorf("expected output to contain %q, got:\n%s", want, out)
			}
		}
		if strings.Contains(out, "nginx") {
			t.Errorf("did not expect prod namespace policy in default status output:\n%s", out)
		}
	})

	t.Run("all-namespaces json overview", func(t *testing.T) {
		app, _, stdout, _ := newTestApp(t, now, p1, p2)
		if err := app.Run(context.Background(), []string{"status", "-A", "-o", "json"}); err != nil {
			t.Fatalf("status -A -o json failed: %v", err)
		}
		var rows []policyStatusOutput
		if err := json.Unmarshal(stdout.Bytes(), &rows); err != nil {
			t.Fatalf("unmarshal json: %v\noutput: %s", err, stdout.String())
		}
		if len(rows) != 2 {
			t.Fatalf("expected 2 policies, got %d", len(rows))
		}
		if rows[0].Name != "sshd" || rows[0].Namespace != "default" || rows[0].Ready != "True" || len(rows[0].ConflictingPolicies) != 1 {
			t.Errorf("unexpected first policy row: %+v", rows[0])
		}
		if rows[1].Name != "nginx" || rows[1].Namespace != "prod" || rows[1].Ready != "False" {
			t.Errorf("unexpected second policy row: %+v", rows[1])
		}
	})

	t.Run("specific policy includes active banned IPs", func(t *testing.T) {
		app, _, stdout, _ := newTestApp(t, now, p1, b1, b2, bOther)
		if err := app.Run(context.Background(), []string{"status", "sshd"}); err != nil {
			t.Fatalf("status sshd failed: %v", err)
		}
		out := stdout.String()
		for _, want := range []string{"sshd", "Active Bans (2):", "203.0.113.10/32", "198.51.100.5/32", "permanent", exp.Format(time.RFC3339)} {
			if !strings.Contains(out, want) {
				t.Errorf("expected output to contain %q, got:\n%s", want, out)
			}
		}
		if strings.Contains(out, "192.0.2.1/32") {
			t.Errorf("did not expect ban from other policy in output:\n%s", out)
		}
	})

	t.Run("specific policy json output", func(t *testing.T) {
		app, _, stdout, _ := newTestApp(t, now, p1, b1, b2)
		if err := app.Run(context.Background(), []string{"status", "sshd", "-o", "json"}); err != nil {
			t.Fatalf("status sshd -o json failed: %v", err)
		}
		var detail policyStatusOutput
		if err := json.Unmarshal(stdout.Bytes(), &detail); err != nil {
			t.Fatalf("unmarshal json: %v", err)
		}
		if detail.Name != "sshd" || len(detail.BannedIPs) != 2 {
			t.Fatalf("expected policy sshd with 2 banned IPs, got %+v", detail)
		}
	})

	t.Run("policy name with all-namespaces rejected", func(t *testing.T) {
		app, _, _, _ := newTestApp(t, now, p1)
		if err := app.Run(context.Background(), []string{"status", "sshd", "-A"}); err == nil {
			t.Fatal("expected error when combining policy name with -A")
		}
	})
}

func TestBanCommand(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 0, 0, 0, time.UTC)

	t.Run("permanent ban when duration omitted", func(t *testing.T) {
		app, fakeClient, stdout, _ := newTestApp(t, now)
		if err := app.Run(context.Background(), []string{"ban", "203.0.113.42", "--policy", "sshd", "--reason", "manual block"}); err != nil {
			t.Fatalf("ban failed: %v", err)
		}

		expectedName := bannedIPResourceName("sshd", "203.0.113.42/32")
		var got v1alpha1.BannedIP
		if err := fakeClient.Get(context.Background(), types.NamespacedName{Name: expectedName, Namespace: "default"}, &got); err != nil {
			t.Fatalf("expected BannedIP %s to exist: %v", expectedName, err)
		}
		if got.Spec.IP != "203.0.113.42/32" {
			t.Errorf("expected normalized IP 203.0.113.42/32, got %q", got.Spec.IP)
		}
		if got.Spec.PolicyName != "sshd" {
			t.Errorf("expected policy sshd, got %q", got.Spec.PolicyName)
		}
		if got.Spec.Source != v1alpha1.BanSourceManual {
			t.Errorf("expected source %q, got %q", v1alpha1.BanSourceManual, got.Spec.Source)
		}
		if got.Spec.ExpiresAt != nil {
			t.Errorf("expected nil ExpiresAt for permanent ban, got %v", got.Spec.ExpiresAt)
		}
		if got.Spec.Reason != "manual block" {
			t.Errorf("expected custom reason, got %q", got.Spec.Reason)
		}
		if got.Labels["fail2kube.io/policy"] != "sshd" || got.Labels["app.kubernetes.io/managed-by"] != "fail2kube" {
			t.Errorf("unexpected labels: %+v", got.Labels)
		}
		if !strings.Contains(stdout.String(), "permanent") {
			t.Errorf("expected stdout to mention permanent, got: %s", stdout.String())
		}
	})

	t.Run("permanent ban when duration is -1", func(t *testing.T) {
		app, fakeClient, _, _ := newTestApp(t, now)
		if err := app.Run(context.Background(), []string{"ban", "2001:db8::1", "--policy", "sshd", "--duration", "-1", "-n", "prod"}); err != nil {
			t.Fatalf("ban with -1 duration failed: %v", err)
		}

		expectedName := bannedIPResourceName("sshd", "2001:db8::1/128")
		var got v1alpha1.BannedIP
		if err := fakeClient.Get(context.Background(), types.NamespacedName{Name: expectedName, Namespace: "prod"}, &got); err != nil {
			t.Fatalf("expected IPv6 BannedIP %s in prod: %v", expectedName, err)
		}
		if got.Spec.ExpiresAt != nil {
			t.Errorf("expected nil ExpiresAt for -1 duration, got %v", got.Spec.ExpiresAt)
		}
	})

	t.Run("timed ban sets expiresAt to now + duration", func(t *testing.T) {
		app, fakeClient, stdout, _ := newTestApp(t, now)
		if err := app.Run(context.Background(), []string{"ban", "198.51.100.7/24", "--policy", "nginx", "--duration", "2h", "-o", "json"}); err != nil {
			t.Fatalf("timed ban failed: %v", err)
		}

		expectedName := bannedIPResourceName("nginx", "198.51.100.0/24")
		var got v1alpha1.BannedIP
		if err := fakeClient.Get(context.Background(), types.NamespacedName{Name: expectedName, Namespace: "default"}, &got); err != nil {
			t.Fatalf("expected CIDR BannedIP %s: %v", expectedName, err)
		}
		if got.Spec.ExpiresAt == nil {
			t.Fatal("expected non-nil ExpiresAt for timed ban")
		}
		wantExpiry := now.Add(2 * time.Hour)
		if !got.Spec.ExpiresAt.Time.Equal(wantExpiry) {
			t.Errorf("expected ExpiresAt %v, got %v", wantExpiry, got.Spec.ExpiresAt.Time)
		}

		var outObj v1alpha1.BannedIP
		if err := json.Unmarshal(stdout.Bytes(), &outObj); err != nil {
			t.Fatalf("unmarshal json output: %v", err)
		}
		if outObj.Name != expectedName {
			t.Errorf("expected JSON output name %q, got %q", expectedName, outObj.Name)
		}
	})

	t.Run("invalid IP rejected", func(t *testing.T) {
		app, _, _, _ := newTestApp(t, now)
		err := app.Run(context.Background(), []string{"ban", "not-an-ip", "--policy", "sshd"})
		if err == nil || !strings.Contains(err.Error(), "invalid IP") {
			t.Fatalf("expected invalid IP error, got %v", err)
		}
	})

	t.Run("missing policy rejected", func(t *testing.T) {
		app, _, _, _ := newTestApp(t, now)
		err := app.Run(context.Background(), []string{"ban", "203.0.113.10"})
		if err == nil || !strings.Contains(err.Error(), "--policy") {
			t.Fatalf("expected --policy required error, got %v", err)
		}
	})

	t.Run("invalid duration rejected", func(t *testing.T) {
		app, _, _, _ := newTestApp(t, now)
		if err := app.Run(context.Background(), []string{"ban", "203.0.113.10", "--policy", "sshd", "--duration", "0s"}); err == nil {
			t.Fatal("expected error for 0s duration")
		}
		if err := app.Run(context.Background(), []string{"ban", "203.0.113.10", "--policy", "sshd", "--duration", "bogus"}); err == nil {
			t.Fatal("expected error for unparseable duration")
		}
	})
}

func TestUnbanCommand(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 0, 0, 0, time.UTC)

	// Simulate both a PodTailer-created ban (bare IP) and a CLI-created ban (normalized CIDR).
	cliBan := makeBannedIP("default", bannedIPResourceName("sshd", "203.0.113.42/32"), "sshd", "203.0.113.42/32", v1alpha1.BanSourceManual, 1, now, nil)
	tailerBan := makeBannedIP("default", bannedIPResourceName("sshd", "203.0.113.42"), "sshd", "203.0.113.42", v1alpha1.BanSourceDetected, 3, now, nil)
	otherPolicyBan := makeBannedIP("default", bannedIPResourceName("nginx", "203.0.113.42/32"), "nginx", "203.0.113.42/32", v1alpha1.BanSourceManual, 1, now, nil)

	t.Run("deletes all matching bans for IP and policy only", func(t *testing.T) {
		app, fakeClient, stdout, _ := newTestApp(t, now, cliBan, tailerBan, otherPolicyBan)
		if err := app.Run(context.Background(), []string{"unban", "203.0.113.42", "--policy", "sshd", "-o", "json"}); err != nil {
			t.Fatalf("unban failed: %v", err)
		}

		var res unbanOutput
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal unban json: %v", err)
		}
		if len(res.Deleted) != 2 {
			t.Fatalf("expected 2 deleted BannedIPs, got %v", res.Deleted)
		}

		var remaining v1alpha1.BannedIPList
		if err := fakeClient.List(context.Background(), &remaining, client.InNamespace("default")); err != nil {
			t.Fatalf("list remaining: %v", err)
		}
		if len(remaining.Items) != 1 || remaining.Items[0].Spec.PolicyName != "nginx" {
			t.Fatalf("expected only nginx ban to remain, got %+v", remaining.Items)
		}
	})

	t.Run("returns error when no matching ban exists", func(t *testing.T) {
		app, _, _, _ := newTestApp(t, now, otherPolicyBan)
		err := app.Run(context.Background(), []string{"unban", "203.0.113.99", "--policy", "sshd"})
		if err == nil || !strings.Contains(err.Error(), "no active ban found") {
			t.Fatalf("expected not found error, got %v", err)
		}
	})
}

func TestListCommand(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 0, 0, 0, time.UTC)
	exp := now.Add(1 * time.Hour)
	delTime := metav1.NewTime(now)

	b1 := makeBannedIP("default", "sshd-1", "sshd", "203.0.113.1/32", v1alpha1.BanSourceDetected, 3, now.Add(-15*time.Minute), &exp)
	b2 := makeBannedIP("default", "nginx-1", "nginx", "198.51.100.2/32", v1alpha1.BanSourceManual, 1, now.Add(-2*time.Hour), nil)
	b3 := makeBannedIP("prod", "sshd-2", "sshd", "192.0.2.3/32", v1alpha1.BanSourceManual, 1, now.Add(-5*time.Minute), nil)
	bTerminating := makeBannedIP("default", "sshd-del", "sshd", "203.0.113.9/32", v1alpha1.BanSourceManual, 1, now.Add(-5*time.Minute), nil)
	bTerminating.DeletionTimestamp = &delTime
	bTerminating.Finalizers = []string{"fail2kube.io/finalizer"}

	t.Run("table output in default namespace excludes terminating bans", func(t *testing.T) {
		app, _, stdout, _ := newTestApp(t, now, b1, b2, b3, bTerminating)
		if err := app.Run(context.Background(), []string{"list"}); err != nil {
			t.Fatalf("list failed: %v", err)
		}
		out := stdout.String()
		for _, want := range []string{"IP", "POLICY", "SOURCE", "OFFENSES", "EXPIRES", "AGE", "203.0.113.1/32", "198.51.100.2/32", "permanent", "15m", "120m"} {
			if !strings.Contains(out, want) {
				t.Errorf("expected output to contain %q, got:\n%s", want, out)
			}
		}
		if strings.Contains(out, "192.0.2.3/32") || strings.Contains(out, "203.0.113.9/32") {
			t.Errorf("did not expect prod or terminating bans in output:\n%s", out)
		}
	})

	t.Run("filter by policy across all namespaces in json", func(t *testing.T) {
		app, _, stdout, _ := newTestApp(t, now, b1, b2, b3)
		if err := app.Run(context.Background(), []string{"-A", "list", "--policy", "sshd", "-o", "json"}); err != nil {
			t.Fatalf("list -A --policy sshd failed: %v", err)
		}
		var rows []bannedIPOutput
		if err := json.Unmarshal(stdout.Bytes(), &rows); err != nil {
			t.Fatalf("unmarshal json: %v", err)
		}
		if len(rows) != 2 {
			t.Fatalf("expected 2 sshd bans across namespaces, got %d", len(rows))
		}
		if rows[0].Namespace != "default" || rows[0].OffenseCount != 3 || rows[0].ExpiresAt != exp.Format(time.RFC3339) {
			t.Errorf("unexpected first row: %+v", rows[0])
		}
		if rows[1].Namespace != "prod" || rows[1].ExpiresAt != "permanent" {
			t.Errorf("unexpected second row: %+v", rows[1])
		}
	})

	t.Run("empty list outputs empty json array", func(t *testing.T) {
		app, _, stdout, _ := newTestApp(t, now)
		if err := app.Run(context.Background(), []string{"list", "-o", "json"}); err != nil {
			t.Fatalf("list -o json failed: %v", err)
		}
		if strings.TrimSpace(stdout.String()) != "[]" {
			t.Errorf("expected empty JSON array [], got %q", stdout.String())
		}
	})
}

func TestGlobalFlagsAndErrors(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 0, 0, 0, time.UTC)

	t.Run("invalid output format rejected", func(t *testing.T) {
		app, _, _, _ := newTestApp(t, now)
		err := app.Run(context.Background(), []string{"list", "-o", "yaml"})
		if err == nil || !strings.Contains(err.Error(), "invalid output format") {
			t.Fatalf("expected invalid output format error, got %v", err)
		}
	})

	t.Run("unknown subcommand rejected", func(t *testing.T) {
		app, _, _, _ := newTestApp(t, now)
		err := app.Run(context.Background(), []string{"bogus"})
		if err == nil || !strings.Contains(err.Error(), "unknown subcommand") {
			t.Fatalf("expected unknown subcommand error, got %v", err)
		}
	})

	t.Run("no args prints usage without error", func(t *testing.T) {
		app, _, stdout, _ := newTestApp(t, now)
		if err := app.Run(context.Background(), nil); err != nil {
			t.Fatalf("unexpected error for empty args: %v", err)
		}
		if !strings.Contains(stdout.String(), "kubectl fail2kube") {
			t.Errorf("expected usage text, got: %s", stdout.String())
		}
	})
}

func TestHistoryCommand(t *testing.T) {
	now := time.Date(2026, 12, 9, 17, 0, 0, 0, time.UTC)
	unbanned := metav1.NewTime(now.Add(-5 * time.Minute))

	p1 := makePolicy("default", "sshd", v1alpha1.EnforcementNetworkPolicy, 2, 1, metav1.ConditionTrue, nil)
	p1.Status.RecentBans = []v1alpha1.BanHistoryEntry{
		{
			IP:           "203.0.113.10/32",
			Source:       v1alpha1.BanSourceDetected,
			Country:      "CN",
			OffenseCount: 2,
			BannedAt:     metav1.NewTime(now.Add(-10 * time.Minute)),
			Reason:       "5 matching log events within 5m",
		},
		{
			IP:           "198.51.100.7/32",
			Source:       v1alpha1.BanSourceManual,
			OffenseCount: 1,
			BannedAt:     metav1.NewTime(now.Add(-30 * time.Minute)),
			UnbannedAt:   &unbanned,
			Reason:       "manual block",
		},
	}

	p2 := makePolicy("default", "nginx", v1alpha1.EnforcementIngressPolicy, 1, 0, metav1.ConditionTrue, nil)
	p2.Status.RecentBans = []v1alpha1.BanHistoryEntry{
		{
			IP:           "192.0.2.20/32",
			Source:       v1alpha1.BanSourceDetected,
			OffenseCount: 1,
			BannedAt:     metav1.NewTime(now.Add(-20 * time.Minute)),
			Reason:       "401 spike",
		},
	}

	pProd := makePolicy("prod", "edge", v1alpha1.EnforcementAdminNetworkPolicy, 0, 1, metav1.ConditionTrue, nil)
	pProd.Status.RecentBans = []v1alpha1.BanHistoryEntry{
		{
			IP:           "203.0.113.99/32",
			Source:       v1alpha1.BanSourceRecidive,
			Country:      "RU",
			OffenseCount: 3,
			BannedAt:     metav1.NewTime(now.Add(-2 * time.Minute)),
			Reason:       "recidive escalation",
		},
	}

	pEmpty := makePolicy("default", "empty-policy", v1alpha1.EnforcementDryRun, 0, 0, metav1.ConditionTrue, nil)

	t.Run("single policy table output", func(t *testing.T) {
		app, _, stdout, _ := newTestApp(t, now, p1, p2)
		if err := app.Run(context.Background(), []string{"history", "sshd"}); err != nil {
			t.Fatalf("history sshd failed: %v", err)
		}
		out := stdout.String()
		for _, want := range []string{
			"POLICY", "IP", "SOURCE", "COUNTRY", "OFFENSES", "BANNED AT", "UNBANNED / STATUS", "REASON",
			"sshd", "203.0.113.10/32", "CN", "active", "198.51.100.7/32", unbanned.UTC().Format(time.RFC3339), "manual block",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("expected output to contain %q, got:\n%s", want, out)
			}
		}
		if strings.Contains(out, "192.0.2.20/32") {
			t.Errorf("did not expect nginx entry in sshd history:\n%s", out)
		}
	})

	t.Run("all policies in namespace", func(t *testing.T) {
		app, _, stdout, _ := newTestApp(t, now, p1, p2, pProd)
		if err := app.Run(context.Background(), []string{"history"}); err != nil {
			t.Fatalf("history failed: %v", err)
		}
		out := stdout.String()
		for _, want := range []string{"203.0.113.10/32", "198.51.100.7/32", "192.0.2.20/32"} {
			if !strings.Contains(out, want) {
				t.Errorf("expected %q in namespace history:\n%s", want, out)
			}
		}
		if strings.Contains(out, "203.0.113.99/32") {
			t.Errorf("did not expect prod entry in default namespace history:\n%s", out)
		}
	})

	t.Run("all namespaces sorted newest-first in table", func(t *testing.T) {
		app, _, stdout, _ := newTestApp(t, now, p1, p2, pProd)
		if err := app.Run(context.Background(), []string{"history", "-A"}); err != nil {
			t.Fatalf("history -A failed: %v", err)
		}
		out := stdout.String()
		if !strings.Contains(out, "NAMESPACE") {
			t.Errorf("expected NAMESPACE header for -A, got:\n%s", out)
		}
		idxProd := strings.Index(out, "203.0.113.99/32")
		idxSSH := strings.Index(out, "203.0.113.10/32")
		idxNginx := strings.Index(out, "192.0.2.20/32")
		if idxProd < 0 || idxSSH < 0 || idxNginx < 0 || !(idxProd < idxSSH && idxSSH < idxNginx) {
			t.Errorf("expected newest-first order (prod -> sshd -> nginx), got:\n%s", out)
		}
	})

	t.Run("json output across all namespaces", func(t *testing.T) {
		app, _, stdout, _ := newTestApp(t, now, p1, pProd)
		if err := app.Run(context.Background(), []string{"history", "-A", "-o", "json"}); err != nil {
			t.Fatalf("history -A -o json failed: %v", err)
		}
		var rows []banHistoryOutput
		if err := json.Unmarshal(stdout.Bytes(), &rows); err != nil {
			t.Fatalf("unmarshal json: %v\noutput: %s", err, stdout.String())
		}
		if len(rows) != 3 {
			t.Fatalf("expected 3 history rows, got %d", len(rows))
		}
		if rows[0].Namespace != "prod" || rows[0].IP != "203.0.113.99/32" || rows[0].Status != "active" {
			t.Errorf("unexpected first row: %+v", rows[0])
		}
		if rows[2].IP != "198.51.100.7/32" || rows[2].Status != "unbanned" || rows[2].UnbannedAt == "" {
			t.Errorf("unexpected third row: %+v", rows[2])
		}
	})

	t.Run("empty history table and json", func(t *testing.T) {
		app, _, stdout, _ := newTestApp(t, now, pEmpty)
		if err := app.Run(context.Background(), []string{"history", "empty-policy"}); err != nil {
			t.Fatalf("history empty-policy failed: %v", err)
		}
		if !strings.Contains(stdout.String(), "No ban history found") {
			t.Errorf("expected empty message, got: %s", stdout.String())
		}

		app2, _, stdout2, _ := newTestApp(t, now, pEmpty)
		if err := app2.Run(context.Background(), []string{"history", "-o", "json"}); err != nil {
			t.Fatalf("history -o json failed: %v", err)
		}
		if strings.TrimSpace(stdout2.String()) != "[]" {
			t.Errorf("expected empty JSON array [], got %q", stdout2.String())
		}
	})

	t.Run("policy name with all-namespaces rejected", func(t *testing.T) {
		app, _, _, _ := newTestApp(t, now, p1)
		if err := app.Run(context.Background(), []string{"history", "sshd", "-A"}); err == nil {
			t.Fatal("expected error when combining policy name with -A")
		}
	})
}
