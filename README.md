# fail2kube

A Kubernetes-native **Fail2Ban** operator written in Go using `controller-runtime`. It watches pod logs via the Kubernetes API, detects brute-force or abusive clients using Fail2Ban's core concepts, and enforces IP bans using **built-in Kubernetes resources** (`networking.k8s.io/v1` `NetworkPolicy` and `Ingress`) with **zero external dependencies or third-party CRDs**.

---

## Fail2Ban Concepts → Kubernetes CRDs

| Traditional Fail2Ban | `fail2kube` |
| :--- | :--- |
| Jail (`[sshd]`, `[nginx-http-auth]`) | `BanPolicy` (`bp`) Custom Resource |
| `filter.d/*.conf` (`failregex`) | `spec.detection.pattern`, `patterns`, or built-in `preset` (`sshd`, `nginx-http-auth`, `http-401`, `http-404-scan`, `postgres-auth`) |
| `ignoreregex` | `spec.detection.ignorePatterns` |
| `ignoreip` | `spec.allowlist` (IPs and CIDRs) |
| `maxretry` / `findtime` / `bantime` | `spec.threshold.maxRetry`, `findTime`, `banDuration` |
| `bantime.increment` / `[recidive]` | `spec.threshold.increment` (`multiplier`, `maxBanDuration`, `recidiveWindow`) |
| `bantime = -1` / `fail2ban-client set <jail> banip <ip>` | `BannedIP` (`bip`) with `spec.expiresAt` omitted (permanent until `kubectl delete`) |
| `action.d` (`iptables` / `nftables`) | Built-in `NetworkPolicy` (`ipBlock.except`, L4) or `Ingress` denylist annotation (L7) |
| Dry-run / observe mode | `spec.enforcement.mode: DryRun` |

---

## Architecture

```text
  Matching Running Pods
         │  client-go GetLogs(Follow: true)
         ▼
  BanPolicyReconciler ──▶ PodTailer (Extractor + SlidingWindow + Recidive)
         │                        │  threshold breached (and not allowlisted)
         │                        ▼
         │                  BannedIP CR (TTL or permanent)
         │                        │
         │                        ▼
         │                BannedIPReconciler (finalizer + TTL requeue)
         │                        │
         ▼                        ▼
  Conflict Detector        Enforcer.Sync / Cleanup
  (watches other           ├── NetworkPolicyEnforcer (dual-stack 0.0.0.0/0 & ::/0 ipBlock.except)
   NetworkPolicies)        └── IngressEnforcer (built-in Ingress denylist annotation)
```

### Key Features

- **Zero External Requirements:** Works out of the box on any Kubernetes cluster with a `NetworkPolicy`-enforcing CNI (Calico, Cilium, Antrea) or standard `Ingress` controller — no custom CNI CRDs, no sidecars, no host `iptables` privileges.
- **Dual-Stack L4 Blocking (`NetworkPolicy`):** Automatically normalizes bare IPs/CIDRs (unmapping IPv4-mapped IPv6 addresses), deduplicates and sorts entries, and maintains a managed `fail2kube-<policy>` `NetworkPolicy` with separate `0.0.0.0/0` and `::/0` `ipBlock.except` blocks. Automatically deletes the `NetworkPolicy` when active bans drop to zero.
- **Built-In L7 Blocking (`IngressPolicy`):** Updates the denylist annotation (default `nginx.ingress.kubernetes.io/denylist-source-range`, configurable via `spec.enforcement.ingressDenylistAnnotation`) on a target `networking.k8s.io/v1` `Ingress` and removes the annotation cleanly when bans expire.
- **Live `NetworkPolicy` Conflict Detection:** Because Kubernetes `NetworkPolicy` rules are additive (union semantics), any other overlapping `NetworkPolicy` allowing `0.0.0.0/0`, `::/0`, or unrestricted `from: []` silently overrides `ipBlock.except`. The operator watches namespace `NetworkPolicy` objects live, populates `status.conflictingPolicies`, sets the `NetworkPolicyConflict` condition, emits a `Warning` Event, and exports `fail2kube_networkpolicy_conflicts`.
- **Production Guardrails:** CEL admission validation (`banDuration >= findTime`, immutable `BannedIP.spec.ip`, required detection filter), `maxActiveBans` blast-radius cap, `trustedProxyHops` right-to-left `X-Forwarded-For` parsing, JSON log `ipField` extraction, non-root distroless container, and least-privilege RBAC.

---

## Quickstart

### Prerequisites

- Go 1.23+
- `kubectl` configured against a Kubernetes cluster (with a `NetworkPolicy`-enforcing CNI such as Calico or Cilium for L4 enforcement)
- `controller-gen` (for regenerating CRDs/RBAC/DeepCopy)

### Run Locally Against Your Current Cluster

```bash
# 1. Generate DeepCopy, CRDs, and RBAC manifests and install CRDs
make install

# 2. Run the operator locally against your kubeconfig context
make run
```

### Deploy In-Cluster (with `kind`)

```bash
# Build container image, load into kind cluster, and deploy CRDs + RBAC + Deployment
make docker-build kind-load deploy

# Verify controller manager is ready
kubectl -n fail2kube-system get pods
```

### Run Unit & `envtest` Integration Tests

```bash
make test
```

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

---

## Sample Manifests

Sample policies are provided in `config/samples/`:

- [`fail2kube_v1alpha1_banpolicy.yaml`](config/samples/fail2kube_v1alpha1_banpolicy.yaml) — Basic `NetworkPolicy` jail matching `demo-auth` login failures.
- [`banpolicy_recidive_ignore.yaml`](config/samples/banpolicy_recidive_ignore.yaml) — Multi-pattern detection with `ignorePatterns`, `allowlist`, and `increment` recidive escalation.
- [`banpolicy_preset_sshd.yaml`](config/samples/banpolicy_preset_sshd.yaml) — Built-in `sshd` Fail2Ban filter preset.
- [`banpolicy_ingress.yaml`](config/samples/banpolicy_ingress.yaml) — Built-in `networking.k8s.io/v1` `IngressPolicy` L7 enforcement with `trustedProxyHops`.
- [`bannedip_manual.yaml`](config/samples/bannedip_manual.yaml) — Manual permanent `BannedIP` (omit `spec.expiresAt`).

### Manual Ban & Unban CLI Equivalents

```bash
# Inspect jails and active bans
kubectl get banpolicies,bannedips -A

# Ban an IP permanently (equivalent to `fail2ban-client set <jail> banip <ip>`)
kubectl apply -f config/samples/bannedip_manual.yaml

# Unban immediately (equivalent to `fail2ban-client set <jail> unbanip <ip>`)
kubectl delete bannedip manual-ban-203-0-113-42 -n fail2kube-demo
```

---

## Prometheus Metrics

Exposed on `:8080/metrics` (configurable via `--metrics-bind-address`):

| Metric | Type | Labels | Description |
| :--- | :--- | :--- | :--- |
| `fail2kube_log_matches_total` | Counter | `namespace`, `policy` | Pod log lines matching a `BanPolicy` filter |
| `fail2kube_bans_created_total` | Counter | `namespace`, `policy`, `source` | Bans created (`source="detected"` or `"manual"`) |
| `fail2kube_bans_escalated_total` | Counter | `namespace`, `policy` | Bans whose duration was escalated via `increment` |
| `fail2kube_bans_expired_total` | Counter | `namespace`, `policy` | Bans automatically removed upon TTL expiration |
| `fail2kube_max_bans_rejected_total` | Counter | `namespace`, `policy` | Ban attempts skipped because `maxActiveBans` was reached |
| `fail2kube_active_bans` | Gauge | `namespace`, `policy` | Current active `BannedIP` count for a `BanPolicy` |
| `fail2kube_watched_pods` | Gauge | `namespace`, `policy` | Current number of running pods being tailed |
| `fail2kube_networkpolicy_conflicts` | Gauge | `namespace`, `policy` | Current count of conflicting allow-all `NetworkPolicy` resources |
