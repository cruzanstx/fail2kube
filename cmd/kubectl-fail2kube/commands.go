package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/duration"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
	"github.com/cruzanstx/fail2kube/internal/enforcer"
)

const defaultManualBanReason = "manual ban via kubectl-fail2kube"

// policyStatusOutput is the JSON representation of a BanPolicy status row.
type policyStatusOutput struct {
	Namespace           string           `json:"namespace"`
	Name                string           `json:"name"`
	Mode                string           `json:"mode"`
	WatchedPods         int32            `json:"watchedPods"`
	ActiveBans          int32            `json:"activeBans"`
	Ready               string           `json:"ready"`
	ConflictingPolicies []string         `json:"conflictingPolicies,omitempty"`
	BannedIPs           []bannedIPOutput `json:"bannedIPs,omitempty"`
}

// bannedIPOutput is the JSON representation of an active BannedIP row.
type bannedIPOutput struct {
	Namespace    string `json:"namespace"`
	Name         string `json:"name"`
	IP           string `json:"ip"`
	Policy       string `json:"policy"`
	Source       string `json:"source"`
	OffenseCount int32  `json:"offenseCount"`
	ExpiresAt    string `json:"expiresAt"`
	Age          string `json:"age"`
}

// unbanOutput is the JSON representation of an unban operation result.
type unbanOutput struct {
	Namespace string   `json:"namespace"`
	Policy    string   `json:"policy"`
	IP        string   `json:"ip"`
	Deleted   []string `json:"deleted"`
}

// banHistoryOutput is the JSON representation of a BanPolicy recentBans row.
type banHistoryOutput struct {
	Namespace    string `json:"namespace"`
	Policy       string `json:"policy"`
	IP           string `json:"ip"`
	Source       string `json:"source"`
	Country      string `json:"country,omitempty"`
	OffenseCount int32  `json:"offenseCount"`
	BannedAt     string `json:"bannedAt"`
	ExpiresAt    string `json:"expiresAt,omitempty"`
	UnbannedAt   string `json:"unbannedAt,omitempty"`
	Status       string `json:"status"`
	Reason       string `json:"reason,omitempty"`
	bannedAtTime time.Time
}

// bannedIPResourceName computes the deterministic BannedIP resource name matching PodTailer.
func bannedIPResourceName(policyName, ip string) string {
	sum := sha256.Sum256([]byte(policyName + ":" + ip))
	suffix := hex.EncodeToString(sum[:6])
	prefix := policyName
	if len(prefix) > 240 {
		prefix = prefix[:240]
	}
	return fmt.Sprintf("%s-%s", prefix, suffix)
}

func (a *App) runStatus(ctx context.Context, common commonFlags, args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	common.bind(fs)

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := common.validateOutput(); err != nil {
		return err
	}
	if len(pos) > 1 {
		return fmt.Errorf("status accepts at most one policy name, got %d arguments", len(pos))
	}
	if len(pos) == 1 && common.allNamespaces {
		return fmt.Errorf("cannot specify both a policy name and --all-namespaces")
	}

	c, ns, err := a.getClientAndNamespace(&common)
	if err != nil {
		return err
	}

	if len(pos) == 1 {
		policyName := pos[0]
		var policy v1alpha1.BanPolicy
		if err := c.Get(ctx, types.NamespacedName{Name: policyName, Namespace: ns}, &policy); err != nil {
			return fmt.Errorf("get BanPolicy %s/%s: %w", ns, policyName, err)
		}

		bans, err := listActiveBannedIPs(ctx, c, ns, false, policyName)
		if err != nil {
			return err
		}

		now := a.now()
		out := toPolicyStatusOutput(&policy)
		banOutputs := make([]bannedIPOutput, 0, len(bans))
		for i := range bans {
			banOutputs = append(banOutputs, toBannedIPOutput(&bans[i], now))
		}
		out.BannedIPs = banOutputs

		if common.output == outputJSON {
			return writeJSON(a.Stdout, out)
		}

		if err := writePoliciesTable(a.Stdout, []policyStatusOutput{out}, false); err != nil {
			return err
		}
		fmt.Fprintln(a.Stdout)
		if len(banOutputs) == 0 {
			fmt.Fprintf(a.Stdout, "Active Bans (0): none\n")
			return nil
		}
		fmt.Fprintf(a.Stdout, "Active Bans (%d):\n", len(banOutputs))
		return writeBannedIPsTable(a.Stdout, banOutputs, false)
	}

	var list v1alpha1.BanPolicyList
	var listOpts []client.ListOption
	if !common.allNamespaces {
		listOpts = append(listOpts, client.InNamespace(ns))
	}
	if err := c.List(ctx, &list, listOpts...); err != nil {
		return fmt.Errorf("list BanPolicies: %w", err)
	}

	sort.Slice(list.Items, func(i, j int) bool {
		if list.Items[i].Namespace != list.Items[j].Namespace {
			return list.Items[i].Namespace < list.Items[j].Namespace
		}
		return list.Items[i].Name < list.Items[j].Name
	})

	rows := make([]policyStatusOutput, 0, len(list.Items))
	for i := range list.Items {
		rows = append(rows, toPolicyStatusOutput(&list.Items[i]))
	}

	if common.output == outputJSON {
		return writeJSON(a.Stdout, rows)
	}
	if len(rows) == 0 {
		if common.allNamespaces {
			fmt.Fprintln(a.Stdout, "No BanPolicies found.")
		} else {
			fmt.Fprintf(a.Stdout, "No BanPolicies found in namespace %q.\n", ns)
		}
		return nil
	}
	return writePoliciesTable(a.Stdout, rows, common.allNamespaces)
}

func (a *App) runBan(ctx context.Context, common commonFlags, args []string) error {
	var policyName string
	var durStr string
	var reason string

	fs := flag.NewFlagSet("ban", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	common.bind(fs)
	fs.StringVar(&policyName, "policy", "", "Name of the BanPolicy jail (required).")
	fs.StringVar(&durStr, "duration", "", "Ban duration (e.g. 1h, 30m). Omit or set to -1 for a permanent ban.")
	fs.StringVar(&reason, "reason", "", "Reason for the manual ban.")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := common.validateOutput(); err != nil {
		return err
	}
	if len(pos) != 1 {
		return fmt.Errorf("ban requires exactly one <ip-or-cidr> argument")
	}
	if strings.TrimSpace(policyName) == "" {
		return fmt.Errorf("--policy is required")
	}

	cidr, _, err := enforcer.NormalizeCIDR(pos[0])
	if err != nil {
		return err
	}

	var expiresAt *metav1.Time
	if durStr != "" && durStr != "-1" {
		dur, err := time.ParseDuration(durStr)
		if err != nil {
			return fmt.Errorf("invalid --duration %q: %w", durStr, err)
		}
		if dur <= 0 {
			return fmt.Errorf("--duration must be positive or -1 for permanent, got %q", durStr)
		}
		t := metav1.NewTime(a.now().UTC().Add(dur))
		expiresAt = &t
	}

	if reason == "" {
		reason = defaultManualBanReason
	}

	c, ns, err := a.getClientAndNamespace(&common)
	if err != nil {
		return err
	}

	name := bannedIPResourceName(policyName, cidr)
	ban := &v1alpha1.BannedIP{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ns,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "fail2kube",
				"fail2kube.io/policy":          policyName,
			},
		},
		Spec: v1alpha1.BannedIPSpec{
			IP:           cidr,
			PolicyName:   policyName,
			ExpiresAt:    expiresAt,
			Reason:       reason,
			OffenseCount: 1,
			Source:       v1alpha1.BanSourceManual,
		},
	}

	if err := c.Create(ctx, ban); err != nil {
		if apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("IP %s is already banned under policy %q (BannedIP %s/%s already exists)", cidr, policyName, ns, name)
		}
		return fmt.Errorf("create BannedIP %s/%s: %w", ns, name, err)
	}

	if common.output == outputJSON {
		return writeJSON(a.Stdout, ban)
	}

	fmt.Fprintf(
		a.Stdout,
		"Banned %s in policy %q (namespace %q, name %q, expires: %s)\n",
		cidr,
		policyName,
		ns,
		name,
		formatExpires(expiresAt),
	)
	return nil
}

func (a *App) runUnban(ctx context.Context, common commonFlags, args []string) error {
	var policyName string

	fs := flag.NewFlagSet("unban", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	common.bind(fs)
	fs.StringVar(&policyName, "policy", "", "Name of the BanPolicy jail (required).")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := common.validateOutput(); err != nil {
		return err
	}
	if len(pos) != 1 {
		return fmt.Errorf("unban requires exactly one <ip-or-cidr> argument")
	}
	if strings.TrimSpace(policyName) == "" {
		return fmt.Errorf("--policy is required")
	}

	rawIP := pos[0]
	targetCIDR, _, err := enforcer.NormalizeCIDR(rawIP)
	if err != nil {
		return err
	}

	c, ns, err := a.getClientAndNamespace(&common)
	if err != nil {
		return err
	}

	bans, err := listActiveBannedIPs(ctx, c, ns, false, policyName)
	if err != nil {
		return err
	}

	var matched []v1alpha1.BannedIP
	for _, item := range bans {
		if item.Spec.IP == rawIP || item.Spec.IP == targetCIDR {
			matched = append(matched, item)
			continue
		}
		if itemCIDR, _, normErr := enforcer.NormalizeCIDR(item.Spec.IP); normErr == nil && itemCIDR == targetCIDR {
			matched = append(matched, item)
		}
	}

	if len(matched) == 0 {
		return fmt.Errorf("no active ban found for %s in policy %q (namespace %q)", targetCIDR, policyName, ns)
	}

	deletedNames := make([]string, 0, len(matched))
	for i := range matched {
		if err := c.Delete(ctx, &matched[i]); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete BannedIP %s/%s: %w", ns, matched[i].Name, err)
		}
		deletedNames = append(deletedNames, matched[i].Name)
	}

	if common.output == outputJSON {
		return writeJSON(a.Stdout, unbanOutput{
			Namespace: ns,
			Policy:    policyName,
			IP:        targetCIDR,
			Deleted:   deletedNames,
		})
	}

	fmt.Fprintf(
		a.Stdout,
		"Unbanned %s from policy %q in namespace %q (deleted: %s)\n",
		targetCIDR,
		policyName,
		ns,
		strings.Join(deletedNames, ", "),
	)
	return nil
}

func (a *App) runList(ctx context.Context, common commonFlags, args []string) error {
	var policyName string

	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	common.bind(fs)
	fs.StringVar(&policyName, "policy", "", "Filter bans by BanPolicy name.")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := common.validateOutput(); err != nil {
		return err
	}
	if len(pos) > 0 {
		return fmt.Errorf("list does not accept positional arguments, got %v", pos)
	}

	c, ns, err := a.getClientAndNamespace(&common)
	if err != nil {
		return err
	}

	bans, err := listActiveBannedIPs(ctx, c, ns, common.allNamespaces, policyName)
	if err != nil {
		return err
	}

	now := a.now()
	rows := make([]bannedIPOutput, 0, len(bans))
	for i := range bans {
		rows = append(rows, toBannedIPOutput(&bans[i], now))
	}

	if common.output == outputJSON {
		return writeJSON(a.Stdout, rows)
	}
	if len(rows) == 0 {
		if common.allNamespaces {
			fmt.Fprintln(a.Stdout, "No active BannedIPs found.")
		} else {
			fmt.Fprintf(a.Stdout, "No active BannedIPs found in namespace %q.\n", ns)
		}
		return nil
	}
	return writeBannedIPsTable(a.Stdout, rows, common.allNamespaces)
}

func (a *App) runHistory(ctx context.Context, common commonFlags, args []string) error {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	common.bind(fs)

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := common.validateOutput(); err != nil {
		return err
	}
	if len(pos) > 1 {
		return fmt.Errorf("history accepts at most one policy name, got %d arguments", len(pos))
	}
	if len(pos) == 1 && common.allNamespaces {
		return fmt.Errorf("cannot specify both a policy name and --all-namespaces")
	}

	c, ns, err := a.getClientAndNamespace(&common)
	if err != nil {
		return err
	}

	var policies []v1alpha1.BanPolicy
	if len(pos) == 1 {
		policyName := pos[0]
		var policy v1alpha1.BanPolicy
		if err := c.Get(ctx, types.NamespacedName{Name: policyName, Namespace: ns}, &policy); err != nil {
			return fmt.Errorf("get BanPolicy %s/%s: %w", ns, policyName, err)
		}
		policies = []v1alpha1.BanPolicy{policy}
	} else {
		var list v1alpha1.BanPolicyList
		var opts []client.ListOption
		if !common.allNamespaces {
			opts = append(opts, client.InNamespace(ns))
		}
		if err := c.List(ctx, &list, opts...); err != nil {
			return fmt.Errorf("list BanPolicies: %w", err)
		}
		policies = list.Items
	}

	rows := make([]banHistoryOutput, 0)
	for i := range policies {
		p := &policies[i]
		for _, entry := range p.Status.RecentBans {
			rows = append(rows, toBanHistoryOutput(p.Namespace, p.Name, entry))
		}
	}

	sort.SliceStable(rows, func(i, j int) bool {
		if !rows[i].bannedAtTime.Equal(rows[j].bannedAtTime) {
			return rows[i].bannedAtTime.After(rows[j].bannedAtTime)
		}
		if rows[i].Namespace != rows[j].Namespace {
			return rows[i].Namespace < rows[j].Namespace
		}
		if rows[i].Policy != rows[j].Policy {
			return rows[i].Policy < rows[j].Policy
		}
		return rows[i].IP < rows[j].IP
	})

	if common.output == outputJSON {
		return writeJSON(a.Stdout, rows)
	}
	if len(rows) == 0 {
		if len(pos) == 1 {
			fmt.Fprintf(a.Stdout, "No ban history found for policy %q in namespace %q.\n", pos[0], ns)
		} else if common.allNamespaces {
			fmt.Fprintln(a.Stdout, "No ban history found.")
		} else {
			fmt.Fprintf(a.Stdout, "No ban history found in namespace %q.\n", ns)
		}
		return nil
	}
	return writeBanHistoryTable(a.Stdout, rows, common.allNamespaces)
}

func toBanHistoryOutput(namespace, policyName string, e v1alpha1.BanHistoryEntry) banHistoryOutput {
	source := e.Source
	if source == "" {
		source = "-"
	}
	offenses := e.OffenseCount
	if offenses <= 0 {
		offenses = 1
	}
	bannedAt := "-"
	if !e.BannedAt.IsZero() {
		bannedAt = e.BannedAt.UTC().Format(time.RFC3339)
	}
	expiresAt := ""
	if e.ExpiresAt != nil && !e.ExpiresAt.IsZero() {
		expiresAt = e.ExpiresAt.UTC().Format(time.RFC3339)
	}
	unbannedAt := ""
	status := "active"
	if e.UnbannedAt != nil && !e.UnbannedAt.IsZero() {
		unbannedAt = e.UnbannedAt.UTC().Format(time.RFC3339)
		status = "unbanned"
	}
	return banHistoryOutput{
		Namespace:    namespace,
		Policy:       policyName,
		IP:           e.IP,
		Source:       source,
		Country:      e.Country,
		OffenseCount: offenses,
		BannedAt:     bannedAt,
		ExpiresAt:    expiresAt,
		UnbannedAt:   unbannedAt,
		Status:       status,
		Reason:       e.Reason,
		bannedAtTime: e.BannedAt.Time.UTC(),
	}
}

func writeBanHistoryTable(w io.Writer, rows []banHistoryOutput, showNamespace bool) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if showNamespace {
		fmt.Fprintln(tw, "NAMESPACE\tPOLICY\tIP\tSOURCE\tCOUNTRY\tOFFENSES\tBANNED AT\tUNBANNED / STATUS\tREASON")
	} else {
		fmt.Fprintln(tw, "POLICY\tIP\tSOURCE\tCOUNTRY\tOFFENSES\tBANNED AT\tUNBANNED / STATUS\tREASON")
	}
	for _, r := range rows {
		country := r.Country
		if country == "" {
			country = "-"
		}
		reason := r.Reason
		if reason == "" {
			reason = "-"
		}
		unbannedOrStatus := r.UnbannedAt
		if unbannedOrStatus == "" {
			unbannedOrStatus = r.Status
		}
		if showNamespace {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n",
				r.Namespace, r.Policy, r.IP, r.Source, country, r.OffenseCount, r.BannedAt, unbannedOrStatus, reason)
		} else {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n",
				r.Policy, r.IP, r.Source, country, r.OffenseCount, r.BannedAt, unbannedOrStatus, reason)
		}
	}
	return tw.Flush()
}

func listActiveBannedIPs(
	ctx context.Context,
	c client.Client,
	namespace string,
	allNamespaces bool,
	policyFilter string,
) ([]v1alpha1.BannedIP, error) {
	var list v1alpha1.BannedIPList
	var opts []client.ListOption
	if !allNamespaces {
		opts = append(opts, client.InNamespace(namespace))
	}
	if err := c.List(ctx, &list, opts...); err != nil {
		return nil, fmt.Errorf("list BannedIPs: %w", err)
	}

	active := make([]v1alpha1.BannedIP, 0, len(list.Items))
	for _, item := range list.Items {
		if !item.DeletionTimestamp.IsZero() {
			continue
		}
		if policyFilter != "" && item.Spec.PolicyName != policyFilter {
			continue
		}
		active = append(active, item)
	}

	sort.Slice(active, func(i, j int) bool {
		if active[i].Namespace != active[j].Namespace {
			return active[i].Namespace < active[j].Namespace
		}
		if active[i].Spec.PolicyName != active[j].Spec.PolicyName {
			return active[i].Spec.PolicyName < active[j].Spec.PolicyName
		}
		if active[i].Spec.IP != active[j].Spec.IP {
			return active[i].Spec.IP < active[j].Spec.IP
		}
		return active[i].Name < active[j].Name
	})

	return active, nil
}

func toPolicyStatusOutput(p *v1alpha1.BanPolicy) policyStatusOutput {
	ready := "Unknown"
	if cond := meta.FindStatusCondition(p.Status.Conditions, "Ready"); cond != nil {
		ready = string(cond.Status)
	}
	var conflicts []string
	if len(p.Status.ConflictingPolicies) > 0 {
		conflicts = append([]string(nil), p.Status.ConflictingPolicies...)
	}
	return policyStatusOutput{
		Namespace:           p.Namespace,
		Name:                p.Name,
		Mode:                string(p.Spec.Enforcement.Mode),
		WatchedPods:         p.Status.WatchedPods,
		ActiveBans:          p.Status.ActiveBans,
		Ready:               ready,
		ConflictingPolicies: conflicts,
	}
}

func toBannedIPOutput(b *v1alpha1.BannedIP, now time.Time) bannedIPOutput {
	source := b.Spec.Source
	if source == "" {
		source = v1alpha1.BanSourceManual
	}
	offenses := b.Spec.OffenseCount
	if offenses <= 0 {
		offenses = 1
	}
	return bannedIPOutput{
		Namespace:    b.Namespace,
		Name:         b.Name,
		IP:           b.Spec.IP,
		Policy:       b.Spec.PolicyName,
		Source:       source,
		OffenseCount: offenses,
		ExpiresAt:    formatExpires(b.Spec.ExpiresAt),
		Age:          formatAge(b.CreationTimestamp, now),
	}
}

func formatExpires(t *metav1.Time) string {
	if t == nil || t.IsZero() {
		return "permanent"
	}
	return t.UTC().Format(time.RFC3339)
}

func formatAge(created metav1.Time, now time.Time) string {
	if created.IsZero() {
		return "<unknown>"
	}
	d := now.Sub(created.Time)
	if d < 0 {
		d = 0
	}
	return duration.HumanDuration(d)
}

func writePoliciesTable(w io.Writer, rows []policyStatusOutput, showNamespace bool) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if showNamespace {
		fmt.Fprintln(tw, "NAMESPACE\tNAME\tMODE\tWATCHED PODS\tACTIVE BANS\tREADY\tCONFLICTS")
	} else {
		fmt.Fprintln(tw, "NAME\tMODE\tWATCHED PODS\tACTIVE BANS\tREADY\tCONFLICTS")
	}
	for _, r := range rows {
		conflicts := "-"
		if len(r.ConflictingPolicies) > 0 {
			conflicts = strings.Join(r.ConflictingPolicies, ",")
		}
		if showNamespace {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%s\t%s\n",
				r.Namespace, r.Name, r.Mode, r.WatchedPods, r.ActiveBans, r.Ready, conflicts)
		} else {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\t%s\n",
				r.Name, r.Mode, r.WatchedPods, r.ActiveBans, r.Ready, conflicts)
		}
	}
	return tw.Flush()
}

func writeBannedIPsTable(w io.Writer, rows []bannedIPOutput, showNamespace bool) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if showNamespace {
		fmt.Fprintln(tw, "NAMESPACE\tIP\tPOLICY\tSOURCE\tOFFENSES\tEXPIRES\tAGE")
	} else {
		fmt.Fprintln(tw, "IP\tPOLICY\tSOURCE\tOFFENSES\tEXPIRES\tAGE")
	}
	for _, r := range rows {
		if showNamespace {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
				r.Namespace, r.IP, r.Policy, r.Source, r.OffenseCount, r.ExpiresAt, r.Age)
		} else {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n",
				r.IP, r.Policy, r.Source, r.OffenseCount, r.ExpiresAt, r.Age)
		}
	}
	return tw.Flush()
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
