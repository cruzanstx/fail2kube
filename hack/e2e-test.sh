#!/usr/bin/env bash
set -euo pipefail

# Live End-to-End verification for fail2kube on kind + Calico.
# Prerequisites:
#   - kubeconfig pointing at the kind cluster with Calico CNI Ready
#   - fail2kube CRDs installed and controller running (in-cluster or locally)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NS="fail2kube-demo"
POLICY_NAME="demo-auth-policy"
NP_NAME="fail2kube-${POLICY_NAME}"

PASS_COUNT=0

log()  { printf "\n==> %s\n" "$*"; }
pass() { PASS_COUNT=$((PASS_COUNT + 1)); printf "  [PASS] %s\n" "$*"; }
fail() { printf "  [FAIL] %s\n" "$*" >&2; exit 1; }

wait_for() {
  local desc="$1"
  local timeout="$2"
  shift 2
  local deadline=$((SECONDS + timeout))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if "$@"; then
      return 0
    fi
    sleep 1
  done
  fail "Timed out after ${timeout}s waiting for: ${desc}"
}

curl_status() {
  local pod="$1"
  local path="$2"
  local timeout="${3:-3}"
  local out
  out="$(kubectl -n "$NS" exec "$pod" -- curl -sS -o /dev/null -w "%{http_code}" --max-time "$timeout" "http://demo-auth${path}" 2>/dev/null || true)"
  out="$(printf '%s' "$out" | tr -d '\r\n')"
  printf '%s' "${out:-000}"
}

pod_blocked() {
  local pod="$1"
  local code
  code="$(curl_status "$pod" "/" 2)"
  [ "$code" = "000" ]
}

pod_allowed() {
  local pod="$1"
  local code
  code="$(curl_status "$pod" "/" 3)"
  [ "$code" = "200" ]
}

find_ban_for_ip() {
  local target_ip="$1"
  kubectl -n "$NS" get bannedips.fail2kube.io -o jsonpath="{range .items[?(@.spec.ip==\"${target_ip}\")]}{.metadata.name}{\"\n\"}{end}" 2>/dev/null | head -n 1
}

log "Preflight: verifying CRDs are installed"
kubectl get crd banpolicies.fail2kube.io bannedips.fail2kube.io >/dev/null \
  || fail "CRDs not installed; run 'make install' first"
pass "CRDs banpolicies.fail2kube.io and bannedips.fail2kube.io present"

log "Setup: deploying demo workload (hack/e2e-demo.yaml)"
kubectl apply -f "${SCRIPT_DIR}/e2e-demo.yaml"

# Clean any leftover test resources from previous runs
kubectl -n "$NS" delete banpolicies.fail2kube.io "$POLICY_NAME" --ignore-not-found >/dev/null 2>&1 || true
kubectl -n "$NS" delete bannedips.fail2kube.io --all --ignore-not-found >/dev/null 2>&1 || true
kubectl -n "$NS" delete networkpolicy allow-all-conflict "$NP_NAME" --ignore-not-found >/dev/null 2>&1 || true

kubectl -n "$NS" rollout status deployment/demo-auth --timeout=120s
kubectl -n "$NS" wait --for=condition=Ready pod/attacker pod/bystander --timeout=120s

ATTACKER_IP="$(kubectl -n "$NS" get pod attacker -o jsonpath='{.status.podIP}')"
BYSTANDER_IP="$(kubectl -n "$NS" get pod bystander -o jsonpath='{.status.podIP}')"
[ -n "$ATTACKER_IP" ] || fail "Could not determine attacker pod IP"
[ -n "$BYSTANDER_IP" ] || fail "Could not determine bystander pod IP"
printf "  attacker IP:  %s\n  bystander IP: %s\n" "$ATTACKER_IP" "$BYSTANDER_IP"

wait_for "baseline connectivity from attacker" 15 pod_allowed attacker
wait_for "baseline connectivity from bystander" 15 pod_allowed bystander
pass "Baseline connectivity OK for attacker and bystander (HTTP 200)"

log "Setup: applying BanPolicy/${POLICY_NAME} (ignorePatterns + allowlist + recidive increment)"
cat <<EOF | kubectl apply -f -
apiVersion: fail2kube.io/v1alpha1
kind: BanPolicy
metadata:
  name: ${POLICY_NAME}
  namespace: ${NS}
spec:
  selector:
    matchLabels:
      app: demo-auth
  detection:
    containerName: server
    pattern: 'failed login from (?P<ip>\S+)'
    ignorePatterns:
      - '\[healthcheck\]'
  threshold:
    maxRetry: 3
    findTime: 15s
    banDuration: 25s
    increment:
      enabled: true
      multiplier: 2
      maxBanDuration: 2m
      recidiveWindow: 10m
  enforcement:
    mode: NetworkPolicy
  allowlist:
    - "${BYSTANDER_IP}/32"
  maxActiveBans: 50
EOF

policy_ready() {
  local watched ready
  watched="$(kubectl -n "$NS" get banpolicy "$POLICY_NAME" -o jsonpath='{.status.watchedPods}' 2>/dev/null || echo 0)"
  ready="$(kubectl -n "$NS" get banpolicy "$POLICY_NAME" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || echo "")"
  [ "${watched:-0}" -ge 1 ] && [ "$ready" = "True" ]
}
wait_for "BanPolicy/${POLICY_NAME} Ready with watchedPods >= 1" 30 policy_ready
# Brief settle so PodTailer's streaming log connection is active before test traffic
sleep 2
pass "BanPolicy/${POLICY_NAME} is Ready and watching demo-auth pod"

# ---------------------------------------------------------------------------
# Test 1: ignorePatterns (ignoreregex) and allowlist (ignoreip) protection
# ---------------------------------------------------------------------------
log "Test 1: ignorePatterns and allowlist protection"
for i in 1 2 3 4; do
  curl_status attacker "/ignored-login" 3 >/dev/null
  curl_status bystander "/login" 3 >/dev/null
done
sleep 4

BAN_COUNT="$(kubectl -n "$NS" get bannedips.fail2kube.io --no-headers 2>/dev/null | wc -l | tr -d ' ')"
[ "$BAN_COUNT" -eq 0 ] || fail "Expected 0 BannedIPs after ignored-login and allowlisted traffic, got ${BAN_COUNT}"
pod_allowed attacker || fail "attacker should not be banned by /ignored-login"
pod_allowed bystander || fail "allowlisted bystander should not be banned by /login"
pass "ignorePatterns skipped [healthcheck] lines and allowlist protected bystander (${BYSTANDER_IP})"

# ---------------------------------------------------------------------------
# Test 2: Manual permanent BannedIP (no expiresAt) apply & unban
# ---------------------------------------------------------------------------
log "Test 2: manual permanent BannedIP apply & delete"
cat <<EOF | kubectl apply -f -
apiVersion: fail2kube.io/v1alpha1
kind: BannedIP
metadata:
  name: manual-attacker-ban
  namespace: ${NS}
spec:
  ip: "${ATTACKER_IP}"
  policyName: ${POLICY_NAME}
  source: manual
  reason: "E2E manual permanent ban test"
EOF

manual_enforced() {
  local enf
  enf="$(kubectl -n "$NS" get bannedip manual-attacker-ban -o jsonpath='{.status.enforced}' 2>/dev/null || echo "")"
  [ "$enf" = "true" ]
}
wait_for "manual-attacker-ban enforced=true" 20 manual_enforced
wait_for "NetworkPolicy/${NP_NAME} created" 15 kubectl -n "$NS" get networkpolicy "$NP_NAME" -o name >/dev/null 2>&1
wait_for "attacker L4 blocked by manual permanent ban" 15 pod_blocked attacker
pod_allowed bystander || fail "bystander should remain unaffected during manual ban"
pass "Manual permanent BannedIP enforced at L4 for attacker while bystander unaffected"

kubectl -n "$NS" delete bannedip manual-attacker-ban --wait=true
np_gone() {
  ! kubectl -n "$NS" get networkpolicy "$NP_NAME" >/dev/null 2>&1
}
wait_for "NetworkPolicy/${NP_NAME} deleted after manual unban" 20 np_gone
wait_for "attacker connectivity restored after manual unban" 15 pod_allowed attacker
pass "Manual permanent BannedIP unbanned cleanly and NetworkPolicy removed"

# ---------------------------------------------------------------------------
# Test 3: Conflicting NetworkPolicy detection
# ---------------------------------------------------------------------------
log "Test 3: conflicting NetworkPolicy detection"
cat <<EOF | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-all-conflict
  namespace: ${NS}
spec:
  podSelector:
    matchLabels:
      app: demo-auth
  policyTypes:
    - Ingress
  ingress:
    - {}
EOF

conflict_detected() {
  local conflicts cond
  conflicts="$(kubectl -n "$NS" get banpolicy "$POLICY_NAME" -o jsonpath='{.status.conflictingPolicies[*]}' 2>/dev/null || echo "")"
  cond="$(kubectl -n "$NS" get banpolicy "$POLICY_NAME" -o jsonpath='{.status.conditions[?(@.type=="NetworkPolicyConflict")].status}' 2>/dev/null || echo "")"
  [[ " ${conflicts} " == *" allow-all-conflict "* ]] && [ "$cond" = "True" ]
}
wait_for "NetworkPolicyConflict detected for allow-all-conflict" 20 conflict_detected
pass "BanPolicy detected conflicting NetworkPolicy allow-all-conflict"

kubectl -n "$NS" delete networkpolicy allow-all-conflict
conflict_cleared() {
  local conflicts cond
  conflicts="$(kubectl -n "$NS" get banpolicy "$POLICY_NAME" -o jsonpath='{.status.conflictingPolicies[*]}' 2>/dev/null || echo "")"
  cond="$(kubectl -n "$NS" get banpolicy "$POLICY_NAME" -o jsonpath='{.status.conditions[?(@.type=="NetworkPolicyConflict")].status}' 2>/dev/null || echo "")"
  [ -z "$conflicts" ] && [ "$cond" = "False" ]
}
wait_for "NetworkPolicyConflict cleared after deleting allow-all-conflict" 20 conflict_cleared
pass "NetworkPolicyConflict cleared cleanly"

# ---------------------------------------------------------------------------
# Test 4: Automated detection -> L4 ban of attacker + bystander unaffected
# ---------------------------------------------------------------------------
log "Test 4: automated detection and Calico L4 ban (offense #1)"
for i in 1 2 3; do
  code="$(curl_status attacker "/login" 3)"
  printf "  attacker /login attempt #%d -> HTTP %s\n" "$i" "$code"
done

DETECTED_BAN=""
detected_ban_ready() {
  DETECTED_BAN="$(find_ban_for_ip "$ATTACKER_IP")"
  [ -n "$DETECTED_BAN" ] || return 1
  local enf
  enf="$(kubectl -n "$NS" get bannedip "$DETECTED_BAN" -o jsonpath='{.status.enforced}' 2>/dev/null || echo "")"
  [ "$enf" = "true" ]
}
wait_for "detected BannedIP for ${ATTACKER_IP} enforced=true" 20 detected_ban_ready

BAN1_SOURCE="$(kubectl -n "$NS" get bannedip "$DETECTED_BAN" -o jsonpath='{.spec.source}')"
BAN1_OFFENSES="$(kubectl -n "$NS" get bannedip "$DETECTED_BAN" -o jsonpath='{.spec.offenseCount}')"
BAN1_EXPIRES="$(kubectl -n "$NS" get bannedip "$DETECTED_BAN" -o jsonpath='{.spec.expiresAt}')"
printf "  Created BannedIP/%s (source=%s, offenseCount=%s, expiresAt=%s)\n" \
  "$DETECTED_BAN" "$BAN1_SOURCE" "$BAN1_OFFENSES" "$BAN1_EXPIRES"

[ "$BAN1_SOURCE" = "detected" ] || fail "Expected source=detected, got '${BAN1_SOURCE}'"
[ "$BAN1_OFFENSES" = "1" ] || fail "Expected offenseCount=1 on first ban, got '${BAN1_OFFENSES}'"
[ -n "$BAN1_EXPIRES" ] || fail "Expected non-empty expiresAt on detected ban"

NP_EXCEPT="$(kubectl -n "$NS" get networkpolicy "$NP_NAME" -o jsonpath='{.spec.ingress[0].from[0].ipBlock.except[*]}')"
[[ " ${NP_EXCEPT} " == *" ${ATTACKER_IP}/32 "* ]] \
  || fail "NetworkPolicy/${NP_NAME} except list '${NP_EXCEPT}' does not contain ${ATTACKER_IP}/32"

wait_for "attacker L4 blocked by Calico NetworkPolicy" 15 pod_blocked attacker
pod_allowed bystander || fail "bystander should remain able to reach demo-auth while attacker is banned"
pass "Detected ban enforced: attacker dropped at L4, bystander still gets HTTP 200"

# ---------------------------------------------------------------------------
# Test 5: Automatic TTL expiry & NetworkPolicy cleanup
# ---------------------------------------------------------------------------
log "Test 5: waiting for automatic TTL expiry (~25s) and NetworkPolicy cleanup"
ban_expired() {
  ! kubectl -n "$NS" get bannedip "$DETECTED_BAN" >/dev/null 2>&1
}
wait_for "BannedIP/${DETECTED_BAN} auto-expired and deleted" 55 ban_expired
wait_for "NetworkPolicy/${NP_NAME} auto-deleted when no active bans remain" 20 np_gone
wait_for "attacker connectivity restored after TTL expiry" 15 pod_allowed attacker
pass "TTL auto-unban deleted BannedIP & NetworkPolicy and restored attacker access"

# ---------------------------------------------------------------------------
# Test 6: Repeat-offense recidive ban escalation (bantime.increment)
# ---------------------------------------------------------------------------
log "Test 6: repeat-offense recidive ban escalation (offense #2)"
for i in 1 2 3; do
  code="$(curl_status attacker "/login" 3)"
  printf "  attacker repeat /login attempt #%d -> HTTP %s\n" "$i" "$code"
done

DETECTED_BAN=""
wait_for "escalated BannedIP for ${ATTACKER_IP} enforced=true" 20 detected_ban_ready

BAN2_OFFENSES="$(kubectl -n "$NS" get bannedip "$DETECTED_BAN" -o jsonpath='{.spec.offenseCount}')"
BAN2_CREATED="$(kubectl -n "$NS" get bannedip "$DETECTED_BAN" -o jsonpath='{.metadata.creationTimestamp}')"
BAN2_EXPIRES="$(kubectl -n "$NS" get bannedip "$DETECTED_BAN" -o jsonpath='{.spec.expiresAt}')"
BAN2_CREATED_EPOCH="$(date -u -d "$BAN2_CREATED" +%s)"
BAN2_EXPIRES_EPOCH="$(date -u -d "$BAN2_EXPIRES" +%s)"
BAN2_DURATION="$((BAN2_EXPIRES_EPOCH - BAN2_CREATED_EPOCH))"

printf "  Escalated BannedIP/%s (offenseCount=%s, duration=%ss, expiresAt=%s)\n" \
  "$DETECTED_BAN" "$BAN2_OFFENSES" "$BAN2_DURATION" "$BAN2_EXPIRES"

[ "$BAN2_OFFENSES" = "2" ] || fail "Expected offenseCount=2 on repeat offense, got '${BAN2_OFFENSES}'"
[ "$BAN2_DURATION" -ge 35 ] || fail "Expected escalated ban duration >= 35s (25s * 2 = 50s), got ${BAN2_DURATION}s"
wait_for "attacker L4 blocked by escalated ban" 15 pod_blocked attacker
pod_allowed bystander || fail "bystander should remain unaffected during escalated ban"
pass "Recidive escalation verified: offenseCount=2 with ${BAN2_DURATION}s ban duration"

# Cleanup escalated ban so cluster is left clean
kubectl -n "$NS" delete bannedip "$DETECTED_BAN" --wait=true >/dev/null
wait_for "NetworkPolicy/${NP_NAME} cleaned up after final cleanup" 20 np_gone

printf "\n======================================================\n"
printf "ALL %d LIVE E2E CHECKS PASSED!\n" "$PASS_COUNT"
printf "======================================================\n"
