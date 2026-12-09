<p align="center">
  <img src="docs/assets/logo.png" alt="fail2kube logo" width="160" />
</p>

<h1 align="center">fail2kube</h1>

<p align="center">
  <strong>Kubernetes-native Fail2Ban operator with zero external dependencies</strong>
</p>

<p align="center">
  <a href="https://github.com/cruzanstx/fail2kube/actions/workflows/ci.yaml"><img src="https://github.com/cruzanstx/fail2kube/actions/workflows/ci.yaml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/cruzanstx/fail2kube/releases/latest"><img src="https://img.shields.io/github/v/release/cruzanstx/fail2kube?sort=semver" alt="Latest Release" /></a>
  <a href="https://github.com/cruzanstx/fail2kube/blob/main/LICENSE"><img src="https://img.shields.io/github/license/cruzanstx/fail2kube" alt="License" /></a>
  <img src="https://img.shields.io/badge/go-1.24+-00ADD8?logo=go&logoColor=white" alt="Go 1.24+" />
</p>

A Kubernetes-native **Fail2Ban** operator written in Go using `controller-runtime`. It watches pod logs via the Kubernetes API, detects brute-force or abusive clients using Fail2Ban's core concepts, and enforces IP bans using **built-in Kubernetes resources** (`NetworkPolicy`, `Ingress`) as well as optional dynamic **`GatewayPolicy`** (Envoy Gateway / Cilium) and **`AdminNetworkPolicy`** backends — all with **zero third-party Go module dependencies**.

---

## Fail2Ban Concepts → Kubernetes CRDs

| Traditional Fail2Ban | `fail2kube` |
| :--- | :--- |
| Jail (`[sshd]`, `[nginx-http-auth]`) | `BanPolicy` (`bp`) Custom Resource |
| `filter.d/*.conf` (`failregex`) | `spec.detection.pattern`, `patterns`, or built-in `preset` (14 presets: `envoy-401`, `gitea`, `home-assistant`, `http-401`, `http-404-scan`, `jellyfin`, `keycloak`, `nginx-botsearch`, `nginx-http-auth`, `postgres-auth`, `sshd`, `traefik-auth`, `vaultwarden`, `wordpress`) |
| `ignoreregex` | `spec.detection.ignorePatterns` |
| `ignoreip` | `spec.allowlist` (IPs and CIDRs) |
| `maxretry` / `findtime` / `bantime` | `spec.threshold.maxRetry`, `findTime`, `banDuration` |
| `bantime.increment` | `spec.threshold.increment` (`multiplier`, `maxBanDuration`, `recidiveWindow`) |
| `[recidive]` (cross-jail escalation) | `spec.detection.recidive` (`enabled`, `sourcePolicies`, `excludePolicies`, `ignoreManualBans`) |
| Reactive geofencing | `spec.detection.geo` (`countryField`, `countryRegex`, `mmdbPath`, `denyCountries`, `allowCountries`, `instantBan`, `banDurationMultiplier`) |
| `action.d` notifications / webhooks | `spec.notifications[]` (`generic`, `discord`, `slack`, `ntfy`, `pushover` + `secretRef`) |
| Curated threat-feed / static blocklists | `spec.blocklists[]` (`preset`: `spamhaus-drop`, `spamhaus-dropv6`, `tor-exit`, `firehol-l1`; custom `url`; or `configMapRef`) |
| Persistent offense state / ban history | `spec.stateCheckpoint` (ConfigMap snapshot across restarts) & `status.recentBans` (`kubectl fail2kube history`) |
| `bantime = -1` / `fail2ban-client set <jail> banip <ip>` | `kubectl fail2kube ban <ip> --policy <jail>` (or `BannedIP` with `spec.expiresAt` omitted) |
| `fail2ban-client status [jail]` | `kubectl fail2kube status [policy-name]` |
| `action.d` (`iptables` / `nftables`) | `NetworkPolicy`, `IngressPolicy`, `GatewayPolicy`, or `AdminNetworkPolicy` |
| Dry-run / observe mode | `spec.enforcement.mode: DryRun` |

---

## Architecture

```mermaid
flowchart TB
    subgraph Workloads["Cluster Workloads"]
        Pods["Matching Running Pods<br/>(all containers or containerName)"]
        OtherNP["Other Namespace NetworkPolicies"]
    end

    subgraph Operator["fail2kube-controller-manager"]
        BPR["BanPolicyReconciler"]
        Tailer["PodTailer<br/>(Multi-container fan-out + Restart dedup)"]
        Extract["Extractor + GeoEvaluator<br/>(14 Presets / Regex / JSON / MMDB)"]
        Window["SlidingWindow + Allowlist<br/>(maxRetry / findTime / increment)"]
        Recidive["Cross-Jail RecidiveTracker<br/>(aggregates BannedIP across jails)"]
        Conflict["NetworkPolicyConflict Detector"]
        BIPR["BannedIPReconciler<br/>(Finalizer + TTL Requeue)"]
        Notify["Async Notifier Dispatcher<br/>(Generic / Discord / Slack / ntfy / Pushover)"]
    end

    subgraph API["Kubernetes API State"]
        BIP[("BannedIP CRs<br/>(TTL or Permanent)")]
        Metrics["Prometheus /metrics<br/>(11 fail2kube_* metrics)"]
    end

    subgraph Enforcers["Enforcement Backends"]
        Dry["DryRun<br/>(Observe only)"]
        NP["NetworkPolicy<br/>(Dual-stack ipBlock.except)"]
        Ing["IngressPolicy<br/>(Denylist annotation)"]
        GW["GatewayPolicy<br/>(Envoy SecurityPolicy / Cilium)"]
        ANP["AdminNetworkPolicy<br/>(Cluster-scoped explicit Deny)"]
    end

    Pods -- "GetLogs (Follow + Timestamps)" --> Tailer
    BPR --> Tailer
    BPR --> Recidive
    OtherNP -. "Live watch" .-> Conflict
    BPR --> Conflict
    Tailer --> Extract --> Window
    Window -- "Threshold breached / 1-strike Geo" --> BIP
    Recidive -- "Cross-jail repeat offender" --> BIP
    BIP --> BIPR
    BIP -. "Watch" .-> Recidive
    BIPR --> Notify
    BIPR --> Dry
    BIPR --> NP
    BIPR --> Ing
    BIPR --> GW
    BIPR --> ANP
    BPR -.-> Metrics
    BIPR -.-> Metrics
```

### Ban & Recidive Lifecycle

```mermaid
sequenceDiagram
    autonumber
    participant Attacker as Client / Attacker
    participant Pod as App / Ingress Pod
    participant Tailer as PodTailer + GeoEvaluator
    participant API as Kubernetes API (BannedIP)
    participant Reconciler as BannedIPReconciler
    participant Enforcer as CNI / Ingress / Gateway
    participant Webhook as Discord / Slack / ntfy

    Attacker->>Pod: Repeated auth failures (or 1-strike denied country)
    Pod-->>Tailer: Streamed log line (RFC3339Nano timestamp)
    Tailer->>Tailer: Deduplicate, match preset/regex, check allowlist & GeoIP
    Tailer->>API: Create BannedIP CR (source=detected, offenseCount=1, expiresAt)
    API-->>Reconciler: Reconcile BannedIP
    Reconciler->>Enforcer: Sync deny rule (NetworkPolicy / Ingress / Gateway / ANP)
    Reconciler-->>Webhook: Async EventBan notification
    Attacker--xEnforcer: Subsequent traffic dropped at L4/L7
    Note over Reconciler,API: Ban TTL expires (unless permanent manual ban)
    Reconciler->>API: Delete expired BannedIP
    Reconciler->>Enforcer: Cleanup rule (auto-delete at 0 active bans)
    Reconciler-->>Webhook: Async EventUnban notification
    Note over Tailer,API: Repeat offense within recidiveWindow -> offenseCount=2 (banDuration * multiplier)<br/>or Cross-Jail RecidiveTracker -> cluster-wide AdminNetworkPolicy ban
```

---

## Enforcement Modes

| Mode | Resource Managed | Scope | Notes |
| :--- | :--- | :--- | :--- |
| `DryRun` | None (observe only) | Namespace | Creates `BannedIP` CRs and metrics without mutating network resources. Default mode. |
| `NetworkPolicy` | `networking.k8s.io/v1` `NetworkPolicy` (`fail2kube-<policy>`) | Namespace | Dual-stack `0.0.0.0/0` & `::/0` `ipBlock.except`. Unmaps IPv4-mapped IPv6, deduplicates/sorts CIDRs, cleans up when bans reach zero, and runs live conflict detection. |
| `IngressPolicy` | `networking.k8s.io/v1` `Ingress` (`spec.enforcement.targetRef`) | Namespace | Updates denylist annotation (default `nginx.ingress.kubernetes.io/denylist-source-range`, configurable via `spec.enforcement.ingressDenylistAnnotation`) and removes it when bans expire. |
| `GatewayPolicy` | Envoy Gateway `SecurityPolicy` (`gateway.envoyproxy.io/v1alpha1`) or Cilium `CiliumNetworkPolicy` / `CiliumClusterwideNetworkPolicy` (`cilium.io/v2`) | Namespace or Cluster | Implemented with dynamic `unstructured.Unstructured` objects — zero extra Go dependencies. Requires `spec.enforcement.targetRef`. |
| `AdminNetworkPolicy` | `policy.networking.k8s.io/v1alpha1` `AdminNetworkPolicy` (`fail2kube-<ns>-<policy>`) | Cluster | Explicit `Deny` rules evaluated before namespace `NetworkPolicy` objects, avoiding additive-union conflicts. Configurable `spec.enforcement.adminNetworkPolicyPriority` (0–1000, default `50`). Zero extra Go dependencies. |

### Key Features

- **Zero External Requirements:** Works out of the box on any Kubernetes cluster with a `NetworkPolicy`-enforcing CNI (Calico, Cilium, Antrea) or standard `Ingress` controller — no sidecars, no host `iptables` privileges, and no third-party Go CRD dependencies even for `GatewayPolicy` or `AdminNetworkPolicy`.
- **Multi-Container Log Tailing & Restart Deduplication:** When `spec.detection.containerName` is omitted, `PodTailer` fans out concurrently across all containers in matching running pods. Per-container log watermarks and timestamp-based deduplication prevent duplicate log lines from double-counting across container restarts or stream reconnects.
- **Live `NetworkPolicy` Conflict Detection:** Because Kubernetes `NetworkPolicy` rules are additive (union semantics), any other overlapping `NetworkPolicy` allowing `0.0.0.0/0`, `::/0`, or unrestricted `from: []` silently overrides `ipBlock.except`. The operator watches namespace `NetworkPolicy` objects live, populates `status.conflictingPolicies`, sets the `NetworkPolicyConflict` condition, emits a `Warning` Event, and exports `fail2kube_networkpolicy_conflicts`.
- **Kubernetes 1.30+ Native Admission Validation:** Ships CRD CEL rules plus optional native `ValidatingAdmissionPolicy` manifests in [`config/admission/`](config/admission/) validating IPs/CIDRs, `maxActiveBans` bounds (`1..10000`), duration invariants, and `targetRef` requirements with zero webhook certificates to manage.
- **14 Built-In Filter Presets:** Ready-to-use `spec.detection.preset` filters for `sshd`, `nginx-http-auth`, `nginx-botsearch`, `http-401`, `http-404-scan`, `postgres-auth`, `traefik-auth`, `envoy-401`, `wordpress`, `keycloak`, `gitea`, `vaultwarden`, `jellyfin`, and `home-assistant`.
- **Reactive Geofencing (Zero-DB & Pure-Go MMDB):** `spec.detection.geo` resolves ISO-3166 country codes directly from JSON log fields (`countryField`, e.g. `cf_ipcountry`), log regexes (`countryRegex`), or a mounted MaxMind/DB-IP `.mmdb` file (`mmdbPath`, zero external Go dependencies). Supports `denyCountries`/`allowCountries`, `instantBan` (1-strike ban), `banDurationMultiplier`, and records the resolved country on `BannedIP.spec.country`.
- **Async Webhook & Alert Notifications:** `spec.notifications` dispatches non-blocking `ban`, `unban`, and `maxBansReached` events to `generic`, `discord`, `slack`, `ntfy`, and `pushover` targets with Kubernetes `Secret` credential resolution (`secretRef.urlKey`, `tokenKey`, `userKey`).
- **Cross-Jail Recidive:** `spec.detection.recidive.enabled: true` watches `BannedIP` events across multiple source jails (same-namespace or `namespace/policy` cross-namespace) without tailing pod logs, escalating repeat offenders to long-lived `source: recidive` bans while preventing self-triggering loops.
- **Curated Threat-Feed & ConfigMap Blocklists:** `spec.blocklists` periodically syncs external HTTP(S) feeds (with built-in `spamhaus-drop`, `spamhaus-dropv6`, `tor-exit`, and `firehol-l1` presets plus ETag/Last-Modified caching) or air-gapped Kubernetes `ConfigMap` CIDR lists, filters out `spec.allowlist`, enforces them alongside reactive bans, and supports blocklist-only policies without pod log tailers.
- **Restart-Resilient Offense State & Ban History:** `SlidingWindow` hydrates repeat-offense counts from active `BannedIP`s and optional `spec.stateCheckpoint` ConfigMaps (`fail2kube-state-<policy>`) so `bantime.increment` survives controller restarts; `status.recentBans` (bounded by `spec.maxBanHistory`) records recent ban/unban events inspectable via `kubectl fail2kube history`.
- **Production Guardrails & Observability:** `maxActiveBans` blast-radius cap, `trustedProxyHops` right-to-left `X-Forwarded-For` parsing, JSON log `ipField` extraction, non-root distroless container, least-privilege RBAC, and ready-to-use Prometheus `ServiceMonitor`, `PrometheusRule`, and Grafana dashboard in [`config/monitoring/`](config/monitoring/).

---

## Installation

### Option 1: Helm Chart (Recommended)

Install directly from the GitHub Container Registry OCI chart repository:

```bash
helm upgrade --install fail2kube oci://ghcr.io/cruzanstx/charts/fail2kube \
  --namespace fail2kube-system \
  --create-namespace
```

Or install from a local clone (`charts/fail2kube`):

```bash
helm upgrade --install fail2kube ./charts/fail2kube \
  --namespace fail2kube-system \
  --create-namespace
```

Enable optional observability and Kubernetes 1.30+ `ValidatingAdmissionPolicy` resources via Helm values (see [`charts/fail2kube/values.yaml`](charts/fail2kube/values.yaml); leave `admission.enabled=false` on clusters older than Kubernetes 1.30, such as Kubernetes 1.25):

```bash
helm upgrade --install fail2kube oci://ghcr.io/cruzanstx/charts/fail2kube \
  --namespace fail2kube-system \
  --create-namespace \
  --set metrics.serviceMonitor.enabled=true \
  --set metrics.prometheusRule.enabled=true \
  --set admission.enabled=true
```

### Option 2: Single-YAML Install Bundle

Apply the generated all-in-one bundle (CRDs, RBAC, and controller Deployment) from a GitHub Release or [`dist/install.yaml`](dist/install.yaml):

```bash
# From the latest release tag (e.g. v0.2.0)
kubectl apply -f https://github.com/cruzanstx/fail2kube/releases/download/v0.2.0/install.yaml

# Or from a local checkout
kubectl apply -f dist/install.yaml
```

### Option 3: Kustomize / Source

#### Prerequisites

- Go 1.23+ (CI builds with Go 1.24)
- `kubectl` configured against a Kubernetes cluster (with a `NetworkPolicy`-enforcing CNI such as Calico or Cilium for L4 enforcement)
- `controller-gen` (for regenerating CRDs/RBAC/DeepCopy)

```bash
# Run locally against your current kubeconfig context
make install
make run

# Or build container image, load into kind, and deploy CRDs + RBAC + Deployment
make docker-build kind-load deploy
kubectl -n fail2kube-system get pods

# Run unit and envtest integration tests
make test
```

---

## `kubectl-fail2kube` CLI Plugin

`kubectl-fail2kube` provides a Fail2Ban-style CLI (`kubectl fail2kube ...`) for inspecting jails and managing active bans.

### Installing the Plugin

- **GitHub Releases:** Download `kubectl-fail2kube-<os>-<arch>` (or `.tar.gz` archive) for `linux`/`darwin` (`amd64`/`arm64`), make it executable, and place `kubectl-fail2kube` on your `PATH`.
- **Krew Template:** A Krew `Plugin` manifest template is provided at [`hack/krew-fail2kube.yaml`](hack/krew-fail2kube.yaml).
- **From Source:**
  ```bash
  make build-cli
  sudo install -m 0755 bin/kubectl-fail2kube /usr/local/bin/kubectl-fail2kube
  ```

### Usage

```text
Usage:
  kubectl fail2kube <command> [arguments] [flags]

Commands:
  status [policy-name]   Show BanPolicy jail status (and active bans for a specific policy)
  ban <ip-or-cidr>       Manually ban an IP address or CIDR under a BanPolicy
  unban <ip-or-cidr>     Remove active ban(s) for an IP address or CIDR from a BanPolicy
  list                   List active BannedIP objects
  history [policy-name]  Show recent ban history from BanPolicy status.recentBans

Common Flags:
  --kubeconfig string    Path to the kubeconfig file to use
  --context string       The name of the kubeconfig context to use
  -n, --namespace string Kubernetes namespace (defaults to current context namespace)
  -A, --all-namespaces   List resources across all namespaces
  -o, --output string    Output format: table or json (default "table")
```

### Examples

```bash
# Show all BanPolicies across all namespaces
kubectl fail2kube status -A

# Show detailed status and active bans for a specific BanPolicy
kubectl fail2kube status ssh-jail -n production

# Manually ban an IP or CIDR (permanent when --duration is omitted or -1)
kubectl fail2kube ban 203.0.113.42 --policy ssh-jail -n production --duration 1h --reason "credential stuffing"
kubectl fail2kube ban 198.51.100.0/24 --policy ssh-jail -n production --duration -1

# List active bans across all namespaces as JSON
kubectl fail2kube list -A -o json

# Filter active bans by BanPolicy
kubectl fail2kube list --policy ssh-jail -n production

# Immediately unban an IP or CIDR
kubectl fail2kube unban 203.0.113.42 --policy ssh-jail -n production

# Inspect recent ban/unban history (single policy or all namespaces)
kubectl fail2kube history ssh-jail -n production
kubectl fail2kube history -A -o json
```

---

## Admission Validation (Kubernetes 1.30+)

> **Cluster Version Requirement:** `ValidatingAdmissionPolicy` (`admissionregistration.k8s.io/v1`) requires **Kubernetes 1.30+**. Leave `admission.enabled: false` (the default) and skip `config/admission/` on older clusters such as Kubernetes 1.25; CRD-level CEL validation still applies automatically.

In addition to CRD-level CEL validation, [`config/admission/`](config/admission/) provides native Kubernetes `ValidatingAdmissionPolicy` and `ValidatingAdmissionPolicyBinding` manifests (`admissionregistration.k8s.io/v1`):

- [`banpolicy-validating-policy.yaml`](config/admission/banpolicy-validating-policy.yaml) (`fail2kube-banpolicy-validation`) — validates `spec.allowlist` entries (`isIP`/`isCIDR`), `spec.maxActiveBans` (`1..10000`), `increment.maxBanDuration >= banDuration`, `targetRef.kind`/`name` for `IngressPolicy` and `GatewayPolicy`, and `banDuration >= findTime > 0s`.
- [`bannedip-validating-policy.yaml`](config/admission/bannedip-validating-policy.yaml) (`fail2kube-bannedip-validation`) — validates `spec.ip` (`isIP`/`isCIDR`), non-empty `spec.policyName`, and `spec.offenseCount >= 1`.

Apply via Kustomize (or set `admission.enabled=true` in Helm):

```bash
kubectl apply -k config/admission
```

---

## Observability & Prometheus Metrics

Ready-to-use monitoring manifests live in [`config/monitoring/`](config/monitoring/):

- [`servicemonitor.yaml`](config/monitoring/servicemonitor.yaml) — Metrics `Service` (`fail2kube-controller-manager-metrics` on `:8080`) and Prometheus Operator `ServiceMonitor`.
- [`prometheusrule.yaml`](config/monitoring/prometheusrule.yaml) — `PrometheusRule` (`fail2kube-alerts`) with 5 alerts: `Fail2KubeControllerDown`, `Fail2KubeMaxBansReached`, `Fail2KubeNetworkPolicyConflict`, `Fail2KubeReconcileErrors`, and `Fail2KubeHighBanSpike`.
- [`grafana-dashboard.json`](config/monitoring/grafana-dashboard.json) — Importable Grafana dashboard for active bans, watched pods, log match rates, escalations, rejections, and conflicts.

Apply standalone monitoring resources (or enable `metrics.serviceMonitor.enabled=true` and `metrics.prometheusRule.enabled=true` in Helm):

```bash
kubectl apply -f config/monitoring/servicemonitor.yaml
kubectl apply -f config/monitoring/prometheusrule.yaml
```

Metrics are exposed on `:8080/metrics` (configurable via `--metrics-bind-address`):

| Metric | Type | Labels | Description |
| :--- | :--- | :--- | :--- |
| `fail2kube_log_matches_total` | Counter | `namespace`, `policy` | Pod log lines matching a `BanPolicy` filter |
| `fail2kube_bans_created_total` | Counter | `namespace`, `policy`, `source` | Bans created (`source="detected"`, `"manual"`, or `"recidive"`) |
| `fail2kube_bans_escalated_total` | Counter | `namespace`, `policy` | Bans whose duration was escalated via `increment` |
| `fail2kube_bans_expired_total` | Counter | `namespace`, `policy` | Bans automatically removed upon TTL expiration |
| `fail2kube_max_bans_rejected_total` | Counter | `namespace`, `policy` | Ban attempts skipped because `maxActiveBans` was reached |
| `fail2kube_active_bans` | Gauge | `namespace`, `policy` | Current active `BannedIP` count for a `BanPolicy` |
| `fail2kube_watched_pods` | Gauge | `namespace`, `policy` | Current number of running pods being tailed |
| `fail2kube_networkpolicy_conflicts` | Gauge | `namespace`, `policy` | Current count of conflicting allow-all `NetworkPolicy` resources |
| `fail2kube_geo_matches_total` | Counter | `namespace`, `policy`, `country` | Log matches triggering a geofencing country rule |
| `fail2kube_recidive_triggers_total` | Counter | `namespace`, `policy` | Cross-jail recidive escalations triggered |
| `fail2kube_notifications_sent_total` | Counter | `namespace`, `policy`, `provider`, `event`, `status` | Outbound notification deliveries (`status="success"` or `"error"`) |
| `fail2kube_blocklist_cidrs` | Gauge | `namespace`, `policy` | Current number of active blocklist CIDRs loaded for a `BanPolicy` |
| `fail2kube_blocklist_sync_errors_total` | Counter | `namespace`, `policy`, `source` | Total number of blocklist source sync errors |

---

## Quick Examples (`v0.2.0` Features)

### Reactive Geofencing (Zero-DB Header or Mounted `.mmdb`)

```yaml
apiVersion: fail2kube.io/v1alpha1
kind: BanPolicy
metadata:
  name: ingress-geofence
spec:
  selector:
    matchLabels:
      app: traefik
  detection:
    preset: traefik-auth
    geo:
      countryField: cf_ipcountry     # zero-DB fast path (or use mmdbPath: /geoip/GeoLite2-Country.mmdb)
      denyCountries: ["CN", "RU"]
      instantBan: true               # 1-strike ban when country matches
      banDurationMultiplier: 4
  threshold:
    maxRetry: 5
    findTime: 5m
    banDuration: 1h
  enforcement:
    mode: NetworkPolicy
```

### Webhook Notifications (Discord / Slack / ntfy / Pushover / Generic)

```yaml
notifications:
  - name: discord-alerts
    provider: discord
    events: ["ban", "unban", "maxBansReached"]
    secretRef:
      name: fail2kube-webhooks
      urlKey: discord-url
```

### Cross-Jail `recidive` Escalation

```yaml
apiVersion: fail2kube.io/v1alpha1
kind: BanPolicy
metadata:
  name: global-recidive
spec:
  selector:
    matchLabels: {}
  detection:
    recidive:
      enabled: true
      sourcePolicies: ["sshd-jail", "kube-system/ingress-nginx-http-401"]
      ignoreManualBans: true
  threshold:
    maxRetry: 3
    findTime: 24h
    banDuration: 168h
  enforcement:
    mode: AdminNetworkPolicy
    adminNetworkPolicyPriority: 50
```

---

## Sample Manifests

Sample policies are provided in `config/samples/`:

- [`fail2kube_v1alpha1_banpolicy.yaml`](config/samples/fail2kube_v1alpha1_banpolicy.yaml) — Basic `NetworkPolicy` jail matching `demo-auth` login failures.
- [`banpolicy_recidive_ignore.yaml`](config/samples/banpolicy_recidive_ignore.yaml) — Multi-pattern detection with `ignorePatterns`, `allowlist`, and `increment` recidive escalation.
- [`banpolicy_preset_sshd.yaml`](config/samples/banpolicy_preset_sshd.yaml) — Built-in `sshd` Fail2Ban filter preset.
- [`banpolicy_ingress.yaml`](config/samples/banpolicy_ingress.yaml) — Built-in `networking.k8s.io/v1` `IngressPolicy` L7 enforcement with `trustedProxyHops`.
- [`banpolicy_gateway.yaml`](config/samples/banpolicy_gateway.yaml) — `GatewayPolicy` enforcement targeting Envoy Gateway `SecurityPolicy` (also supports Cilium `CiliumNetworkPolicy` and `CiliumClusterwideNetworkPolicy`).
- [`banpolicy_admin_networkpolicy.yaml`](config/samples/banpolicy_admin_networkpolicy.yaml) — Cluster-scoped `AdminNetworkPolicy` (`policy.networking.k8s.io/v1alpha1`) explicit `Deny` enforcement.
- [`banpolicy_geofence.yaml`](config/samples/banpolicy_geofence.yaml) — Reactive geofencing (`countryField` / `.mmdb`, `denyCountries`, `instantBan`, `banDurationMultiplier`) with the `traefik-auth` preset.
- [`banpolicy_notifications.yaml`](config/samples/banpolicy_notifications.yaml) — Multi-provider webhook alerting (`discord`, `ntfy`, `generic`) with Kubernetes `Secret` (`secretRef`) credentials.
- [`banpolicy_recidive_crossjail.yaml`](config/samples/banpolicy_recidive_crossjail.yaml) — Cross-jail `recidive` policy aggregating repeat bans across multiple source policies into long-lived `AdminNetworkPolicy` bans.
- [`banpolicy_blocklist.yaml`](config/samples/banpolicy_blocklist.yaml) — Blocklist-only policy combining a curated threat-feed preset (`spamhaus-drop`) with a local `ConfigMap` CIDR list, `allowlist`, `stateCheckpoint`, and `maxBanHistory`.
- [`bannedip_manual.yaml`](config/samples/bannedip_manual.yaml) — Manual permanent `BannedIP` (omit `spec.expiresAt`).

---

## End-to-End Walkthrough (`kind` + Calico)

> **Note:** `kind`'s default `kindnet` CNI does not enforce `NetworkPolicy`. Use `hack/kind-config.yaml` with Calico to verify real L4 packet drops.

```bash
# 1. Create a kind cluster with default CNI disabled
kind create cluster --name fail2kube-dev --config hack/kind-config.yaml

# 2. Install Calico and wait for it to become Ready
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.29.1/manifests/calico.yaml
kubectl -n kube-system rollout status daemonset/calico-node --timeout=180s
kubectl -n kube-system rollout status deployment/coredns --timeout=120s

# 3. Build, load, and deploy the operator
make docker-build kind-load deploy
kubectl -n fail2kube-system rollout status deployment/fail2kube-controller-manager --timeout=120s

# 4. Run the automated live E2E verification suite
./hack/e2e-test.sh
```

The E2E suite deploys `hack/e2e-demo.yaml` (`demo-auth`, `attacker`, `bystander`) and verifies:
1. Automatic log detection, `BannedIP` creation, and live L4 packet drops for `attacker` while `bystander` continues receiving `200 ok`.
2. `ignorePatterns` (`ignoreregex`) and `allowlist` (`ignoreip`) bypass protection.
3. Manual permanent `BannedIP` creation and immediate unban on `kubectl delete`.
4. Live `NetworkPolicyConflict` detection when an overlapping allow-all `NetworkPolicy` is applied and cleared.
5. Automatic TTL expiration, `NetworkPolicy` cleanup, and connectivity restoration.
6. Repeat-offense recidive escalation (`offenseCount: 2` with escalated ban duration).
