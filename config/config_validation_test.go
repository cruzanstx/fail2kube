package config_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
)

var fail2kubeMetricRe = regexp.MustCompile(`fail2kube_[a-z0-9_]+`)

type typeMeta struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
}

type kustomizationFile struct {
	APIVersion string   `json:"apiVersion"`
	Kind       string   `json:"kind"`
	Resources  []string `json:"resources"`
}

type serviceMonitor struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name      string            `json:"name"`
		Namespace string            `json:"namespace"`
		Labels    map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		Selector struct {
			MatchLabels map[string]string `json:"matchLabels"`
		} `json:"selector"`
		NamespaceSelector struct {
			MatchNames []string `json:"matchNames"`
		} `json:"namespaceSelector"`
		Endpoints []struct {
			Port          string `json:"port"`
			Path          string `json:"path"`
			Interval      string `json:"interval"`
			ScrapeTimeout string `json:"scrapeTimeout"`
		} `json:"endpoints"`
	} `json:"spec"`
}

type prometheusRule struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name      string            `json:"name"`
		Namespace string            `json:"namespace"`
		Labels    map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		Groups []struct {
			Name  string `json:"name"`
			Rules []struct {
				Alert       string            `json:"alert"`
				Expr        string            `json:"expr"`
				For         string            `json:"for"`
				Labels      map[string]string `json:"labels"`
				Annotations map[string]string `json:"annotations"`
			} `json:"rules"`
		} `json:"groups"`
	} `json:"spec"`
}

type grafanaDashboard struct {
	Title         string `json:"title"`
	UID           string `json:"uid"`
	SchemaVersion int    `json:"schemaVersion"`
	Panels        []struct {
		ID      int    `json:"id"`
		Title   string `json:"title"`
		Type    string `json:"type"`
		GridPos struct {
			H int `json:"h"`
			W int `json:"w"`
			X int `json:"x"`
			Y int `json:"y"`
		} `json:"gridPos"`
		Targets []struct {
			Expr         string `json:"expr"`
			LegendFormat string `json:"legendFormat"`
			RefID        string `json:"refId"`
		} `json:"targets"`
	} `json:"panels"`
	Templating struct {
		List []struct {
			Name       string          `json:"name"`
			Definition string          `json:"definition"`
			Query      json.RawMessage `json:"query"`
		} `json:"list"`
	} `json:"templating"`
}

// readYAMLDocuments splits a multi-document YAML file into JSON-encoded documents.
func readYAMLDocuments(t *testing.T, path string) [][]byte {
	t.Helper()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	reader := utilyaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(raw)))
	var docs [][]byte
	for {
		doc, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("split YAML %s: %v", path, err)
		}
		trimmed := bytes.TrimSpace(doc)
		if len(trimmed) == 0 {
			continue
		}
		jsonBytes, err := utilyaml.ToJSON(trimmed)
		if err != nil {
			t.Fatalf("convert YAML to JSON in %s: %v", path, err)
		}
		docs = append(docs, jsonBytes)
	}
	if len(docs) == 0 {
		t.Fatalf("%s contains no YAML documents", path)
	}
	return docs
}

// extractDefinedMetrics parses internal/metrics/metrics.go via Go AST and returns
// every prometheus metric Name defined there.
func extractDefinedMetrics(t *testing.T) map[string]struct{} {
	t.Helper()

	metricsPath := filepath.Join("..", "internal", "metrics", "metrics.go")
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, metricsPath, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", metricsPath, err)
	}

	defined := make(map[string]struct{})
	ast.Inspect(file, func(n ast.Node) bool {
		kv, ok := n.(*ast.KeyValueExpr)
		if !ok {
			return true
		}
		ident, ok := kv.Key.(*ast.Ident)
		if !ok || ident.Name != "Name" {
			return true
		}
		lit, ok := kv.Value.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		val, err := strconv.Unquote(lit.Value)
		if err != nil {
			t.Fatalf("unquote metric name %s: %v", lit.Value, err)
		}
		if strings.HasPrefix(val, "fail2kube_") {
			defined[val] = struct{}{}
		}
		return true
	})

	if len(defined) == 0 {
		t.Fatalf("no fail2kube_* metrics found in %s", metricsPath)
	}
	return defined
}

func TestAdmissionPoliciesValid(t *testing.T) {
	admissionDir := "admission"
	entries, err := os.ReadDir(admissionDir)
	if err != nil {
		t.Fatalf("read %s: %v", admissionDir, err)
	}

	policies := make(map[string]admissionregistrationv1.ValidatingAdmissionPolicy)
	bindings := make(map[string]admissionregistrationv1.ValidatingAdmissionPolicyBinding)
	coveredResources := make(map[string]bool)
	sawKustomization := false

	for _, entry := range entries {
		if entry.IsDir() || (!strings.HasSuffix(entry.Name(), ".yaml") && !strings.HasSuffix(entry.Name(), ".yml")) {
			continue
		}
		fullPath := filepath.Join(admissionDir, entry.Name())
		for _, doc := range readYAMLDocuments(t, fullPath) {
			var meta typeMeta
			if err := json.Unmarshal(doc, &meta); err != nil {
				t.Fatalf("%s: unmarshal TypeMeta: %v", fullPath, err)
			}

			switch meta.Kind {
			case "Kustomization":
				sawKustomization = true
				var k kustomizationFile
				if err := json.Unmarshal(doc, &k); err != nil {
					t.Fatalf("%s: unmarshal Kustomization: %v", fullPath, err)
				}
				if len(k.Resources) == 0 {
					t.Errorf("%s: Kustomization has no resources", fullPath)
				}
				for _, res := range k.Resources {
					resPath := filepath.Join(admissionDir, res)
					if _, err := os.Stat(resPath); err != nil {
						t.Errorf("%s: referenced resource %q does not exist: %v", fullPath, res, err)
					}
				}

			case "ValidatingAdmissionPolicy":
				if meta.APIVersion != "admissionregistration.k8s.io/v1" {
					t.Errorf("%s: expected apiVersion admissionregistration.k8s.io/v1, got %q", fullPath, meta.APIVersion)
				}
				var p admissionregistrationv1.ValidatingAdmissionPolicy
				if err := json.Unmarshal(doc, &p); err != nil {
					t.Fatalf("%s: unmarshal ValidatingAdmissionPolicy: %v", fullPath, err)
				}
				if p.Name == "" {
					t.Errorf("%s: ValidatingAdmissionPolicy metadata.name is empty", fullPath)
				}
				if p.Spec.MatchConstraints == nil || len(p.Spec.MatchConstraints.ResourceRules) == 0 {
					t.Errorf("%s (%s): matchConstraints.resourceRules must not be empty", fullPath, p.Name)
				} else {
					for _, rule := range p.Spec.MatchConstraints.ResourceRules {
						if !slices.Contains(rule.APIGroups, "fail2kube.io") {
							t.Errorf("%s (%s): resourceRule missing apiGroup fail2kube.io", fullPath, p.Name)
						}
						if !slices.Contains(rule.APIVersions, "v1alpha1") {
							t.Errorf("%s (%s): resourceRule missing apiVersion v1alpha1", fullPath, p.Name)
						}
						for _, res := range rule.Resources {
							coveredResources[res] = true
						}
					}
				}
				if len(p.Spec.Validations) == 0 {
					t.Errorf("%s (%s): validations must not be empty", fullPath, p.Name)
				}
				for i, v := range p.Spec.Validations {
					if strings.TrimSpace(v.Expression) == "" {
						t.Errorf("%s (%s): validation[%d] has empty expression", fullPath, p.Name, i)
					}
					if strings.TrimSpace(v.Message) == "" {
						t.Errorf("%s (%s): validation[%d] has empty message", fullPath, p.Name, i)
					}
				}
				policies[p.Name] = p

			case "ValidatingAdmissionPolicyBinding":
				if meta.APIVersion != "admissionregistration.k8s.io/v1" {
					t.Errorf("%s: expected apiVersion admissionregistration.k8s.io/v1, got %q", fullPath, meta.APIVersion)
				}
				var b admissionregistrationv1.ValidatingAdmissionPolicyBinding
				if err := json.Unmarshal(doc, &b); err != nil {
					t.Fatalf("%s: unmarshal ValidatingAdmissionPolicyBinding: %v", fullPath, err)
				}
				if b.Name == "" {
					t.Errorf("%s: ValidatingAdmissionPolicyBinding metadata.name is empty", fullPath)
				}
				if b.Spec.PolicyName == "" {
					t.Errorf("%s (%s): spec.policyName is empty", fullPath, b.Name)
				}
				if !slices.Contains(b.Spec.ValidationActions, admissionregistrationv1.Deny) {
					t.Errorf("%s (%s): validationActions must include Deny", fullPath, b.Name)
				}
				bindings[b.Spec.PolicyName] = b

			default:
				t.Errorf("%s: unexpected resource kind %q", fullPath, meta.Kind)
			}
		}
	}

	if !sawKustomization {
		t.Error("config/admission/kustomization.yaml not found")
	}
	for _, required := range []string{"banpolicies", "bannedips"} {
		if !coveredResources[required] {
			t.Errorf("no ValidatingAdmissionPolicy covers resource %q", required)
		}
	}
	for name := range policies {
		if _, ok := bindings[name]; !ok {
			t.Errorf("ValidatingAdmissionPolicy %q has no matching ValidatingAdmissionPolicyBinding", name)
		}
	}
	for policyName, b := range bindings {
		if _, ok := policies[policyName]; !ok {
			t.Errorf("ValidatingAdmissionPolicyBinding %q references unknown policy %q", b.Name, policyName)
		}
	}
}

func TestServiceMonitorValid(t *testing.T) {
	path := filepath.Join("monitoring", "servicemonitor.yaml")
	docs := readYAMLDocuments(t, path)

	var foundService, foundSM bool
	var svc corev1.Service
	var sm serviceMonitor

	for _, doc := range docs {
		var meta typeMeta
		if err := json.Unmarshal(doc, &meta); err != nil {
			t.Fatalf("%s: unmarshal TypeMeta: %v", path, err)
		}
		switch meta.Kind {
		case "Service":
			if err := json.Unmarshal(doc, &svc); err != nil {
				t.Fatalf("%s: unmarshal Service: %v", path, err)
			}
			foundService = true
		case "ServiceMonitor":
			if meta.APIVersion != "monitoring.coreos.com/v1" {
				t.Errorf("%s: expected apiVersion monitoring.coreos.com/v1, got %q", path, meta.APIVersion)
			}
			if err := json.Unmarshal(doc, &sm); err != nil {
				t.Fatalf("%s: unmarshal ServiceMonitor: %v", path, err)
			}
			foundSM = true
		default:
			t.Errorf("%s: unexpected kind %q", path, meta.Kind)
		}
	}

	if !foundService {
		t.Fatal("servicemonitor.yaml must define the metrics Service")
	}
	if !foundSM {
		t.Fatal("servicemonitor.yaml must define a ServiceMonitor")
	}
	if svc.Namespace != "fail2kube-system" {
		t.Errorf("Service namespace = %q, want fail2kube-system", svc.Namespace)
	}
	if len(svc.Spec.Ports) == 0 || svc.Spec.Ports[0].Name != "metrics" || svc.Spec.Ports[0].Port != 8080 {
		t.Errorf("Service must expose port metrics:8080, got %+v", svc.Spec.Ports)
	}
	if len(sm.Spec.Endpoints) == 0 {
		t.Fatal("ServiceMonitor must define at least one endpoint")
	}
	if sm.Spec.Endpoints[0].Port != "metrics" || sm.Spec.Endpoints[0].Path != "/metrics" {
		t.Errorf("ServiceMonitor endpoint = %+v, want port=metrics path=/metrics", sm.Spec.Endpoints[0])
	}
	for k, v := range sm.Spec.Selector.MatchLabels {
		if svc.Labels[k] != v {
			t.Errorf("ServiceMonitor selector %s=%s does not match Service label %q", k, v, svc.Labels[k])
		}
	}
}

func TestPrometheusRuleAndMetricsCrossCheck(t *testing.T) {
	definedMetrics := extractDefinedMetrics(t)

	path := filepath.Join("monitoring", "prometheusrule.yaml")
	docs := readYAMLDocuments(t, path)
	if len(docs) != 1 {
		t.Fatalf("%s: expected 1 document, got %d", path, len(docs))
	}

	var pr prometheusRule
	if err := json.Unmarshal(docs[0], &pr); err != nil {
		t.Fatalf("%s: unmarshal PrometheusRule: %v", path, err)
	}
	if pr.APIVersion != "monitoring.coreos.com/v1" || pr.Kind != "PrometheusRule" {
		t.Fatalf("%s: unexpected apiVersion/kind: %s/%s", path, pr.APIVersion, pr.Kind)
	}
	if len(pr.Spec.Groups) == 0 {
		t.Fatal("PrometheusRule has no rule groups")
	}

	seenAlerts := make(map[string]bool)
	referencedCount := 0

	for _, g := range pr.Spec.Groups {
		if g.Name == "" {
			t.Error("PrometheusRule group has empty name")
		}
		for _, r := range g.Rules {
			if r.Alert == "" {
				t.Errorf("group %q has rule with empty alert name", g.Name)
			}
			if strings.TrimSpace(r.Expr) == "" {
				t.Errorf("alert %q has empty expr", r.Alert)
			}
			if r.Labels["severity"] == "" {
				t.Errorf("alert %q missing severity label", r.Alert)
			}
			if r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
				t.Errorf("alert %q missing summary or description annotation", r.Alert)
			}
			seenAlerts[r.Alert] = true

			for _, metric := range fail2kubeMetricRe.FindAllString(r.Expr, -1) {
				referencedCount++
				if _, ok := definedMetrics[metric]; !ok {
					t.Errorf("PrometheusRule alert %q references unknown metric %q (not in internal/metrics/metrics.go)", r.Alert, metric)
				}
			}
		}
	}

	for _, required := range []string{
		"Fail2KubeControllerDown",
		"Fail2KubeMaxBansReached",
		"Fail2KubeNetworkPolicyConflict",
		"Fail2KubeReconcileErrors",
	} {
		if !seenAlerts[required] {
			t.Errorf("PrometheusRule missing required alert %q", required)
		}
	}
	if referencedCount == 0 {
		t.Error("PrometheusRule must reference at least one fail2kube_* metric")
	}
}

func TestGrafanaDashboardAndMetricsCrossCheck(t *testing.T) {
	definedMetrics := extractDefinedMetrics(t)

	path := filepath.Join("monitoring", "grafana-dashboard.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	var dash grafanaDashboard
	if err := json.Unmarshal(raw, &dash); err != nil {
		t.Fatalf("%s: invalid JSON: %v", path, err)
	}
	if dash.Title == "" || dash.UID == "" || dash.SchemaVersion == 0 {
		t.Errorf("Grafana dashboard missing required metadata (title=%q, uid=%q, schemaVersion=%d)", dash.Title, dash.UID, dash.SchemaVersion)
	}
	if len(dash.Panels) == 0 {
		t.Fatal("Grafana dashboard has no panels")
	}

	referenced := make(map[string]bool)
	for _, p := range dash.Panels {
		if p.Title == "" || p.Type == "" {
			t.Errorf("panel id=%d missing title or type", p.ID)
		}
		if p.GridPos.W <= 0 || p.GridPos.H <= 0 {
			t.Errorf("panel %q has invalid gridPos %+v", p.Title, p.GridPos)
		}
		if len(p.Targets) == 0 {
			t.Errorf("panel %q has no targets", p.Title)
		}
		for _, target := range p.Targets {
			if strings.TrimSpace(target.Expr) == "" {
				t.Errorf("panel %q target %q has empty expr", p.Title, target.RefID)
			}
			for _, metric := range fail2kubeMetricRe.FindAllString(target.Expr, -1) {
				referenced[metric] = true
				if _, ok := definedMetrics[metric]; !ok {
					t.Errorf("Grafana panel %q references unknown metric %q (not in internal/metrics/metrics.go)", p.Title, metric)
				}
			}
		}
	}

	for _, tmpl := range dash.Templating.List {
		for _, metric := range fail2kubeMetricRe.FindAllString(tmpl.Definition+" "+string(tmpl.Query), -1) {
			referenced[metric] = true
			if _, ok := definedMetrics[metric]; !ok {
				t.Errorf("Grafana template variable %q references unknown metric %q", tmpl.Name, metric)
			}
		}
	}

	for metric := range definedMetrics {
		if !referenced[metric] {
			t.Errorf("defined metric %q from internal/metrics/metrics.go is not covered in grafana-dashboard.json", metric)
		}
	}
}
