#!/usr/bin/env bash
# Move metrics-server and kubelet-csr-approver between kube-system and platform-system on a
# live cluster (NSA 1.12 / KSV037 flags every workload and Service in kube-system).
#
#   move-system-addons.sh --kubeconfig FILE              # dry-run (default): print the plan
#   move-system-addons.sh --kubeconfig FILE --apply      # kube-system -> platform-system
#   move-system-addons.sh --kubeconfig FILE --rollback   # platform-system -> kube-system
#
# D-NSA-112-MOVE: the script clones the live objects instead of re-rendering charts, so the
# running configuration (probes, UID, args, node IP regex) is preserved exactly and nothing
# depends on chart availability. Cost: the clone carries the live shape, not the Git shape;
# Argo CD converges the approver to Git on its next sync. Escape hatch: --rollback.
#
# Ordering contract (re-runnable after any crash; every step checks live state first):
#   metrics-server: widen the three subject lists to old+new -> create the new stack -> wait
#     Ready -> flip the APIService (zero downtime, both stacks exist) -> wait Available and
#     `kubectl top` -> delete the old stack -> narrow the subject lists.
#   kubelet-csr-approver: record the original replica count in an annotation on the old
#     Deployment -> snapshot -> scale the old Deployment to 0 and wait for its pods (never two
#     approvers) -> create the new stack (replicas restored from the annotation, so a re-run after
#     a crash between scale-down and create still clones the original count) -> wait Ready ->
#     delete the old stack. CSR approval pauses for the duration; kubelet serving certs renew rarely.
#     This section only matters on bootstrap-only installs (no Argo CD Application): with Argo CD
#     auto-sync and prune the new approver is normally created and the old one pruned first, and a
#     brief overlap of two approvers is harmless.
# The kubelet-csr-approver Application (devtools) must already target the destination
# namespace, otherwise Argo CD (selfHeal) would recreate the objects this script removes.
set -euo pipefail

kubeconfig="" direction=forward execute=false only=all
timeout=180 poll="${MOVE_POLL_SECONDS:-5}"
src=kube-system dst=platform-system
work=""

die() { echo "ERROR: $*" >&2; exit 1; }
usage() {
  echo "Usage: $0 [--kubeconfig FILE] [--apply | --rollback] [--dry-run]"
  echo "       [--only metrics-server|kubelet-csr-approver] [--timeout SECONDS]"
  echo "Default is a dry-run of --apply. --apply moves kube-system -> platform-system,"
  echo "--rollback moves it back; --dry-run with either only prints the plan."
}
while (($#)); do
  case "$1" in
    --kubeconfig) kubeconfig="${2:?--kubeconfig requires a file}"; shift 2 ;;
    --apply) execute=true; direction=forward; shift ;;
    --rollback) execute=true; direction=back; shift ;;
    --dry-run) execute=false; shift ;;
    --only) only="${2:?--only requires a component}"; shift 2 ;;
    --timeout) timeout="${2:?--timeout requires seconds}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument $1" ;;
  esac
done
[[ "$only" =~ ^(all|metrics-server|kubelet-csr-approver)$ ]] || die "unknown component $only"
[[ "$timeout" =~ ^[1-9][0-9]*$ ]] || die "--timeout must be a positive integer"
[[ -z "$kubeconfig" || -r "$kubeconfig" ]] || die "kubeconfig $kubeconfig is not readable"
if [[ "$direction" == back ]]; then src=platform-system dst=kube-system; fi
# Pod label: opted out of the ambient mesh in platform-system, absent in kube-system.
mesh=true
[[ "$dst" == platform-system ]] || mesh=false

kube() { kubectl ${kubeconfig:+--kubeconfig "$kubeconfig"} --request-timeout=30s "$@"; }
# act runs a mutating command; in dry-run it only prints it.
act() {
  if [[ "$execute" == true ]]; then
    echo "+ $*"
    "$@"
  else
    echo "PLAN: $*"
  fi
}
fetch() { # KIND NAME [NAMESPACE] -> live JSON, non-zero when absent
  local kind="$1" name="$2" ns="${3:-}"
  kube get "$kind" "$name" ${ns:+-n "$ns"} -o json 2>/dev/null
}
present() { fetch "$@" >/dev/null; }

# Strip server-owned fields, retarget the namespace, retarget ServiceAccount subjects and set
# the mesh opt-out label. The Argo tracking-id embeds the namespace, so it is dropped and Argo
# re-adds its own on the next sync.
clone_filter='
  del(.status, .metadata.uid, .metadata.resourceVersion, .metadata.creationTimestamp,
      .metadata.generation, .metadata.managedFields, .metadata.ownerReferences, .metadata.selfLink)
  | .metadata.namespace = $ns
  | del(.metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"],
        .metadata.annotations["deployment.kubernetes.io/revision"],
        .metadata.annotations["argocd.argoproj.io/tracking-id"])
  | if .kind == "Service" then del(.spec.clusterIP, .spec.clusterIPs) else . end
  | if .kind == "RoleBinding" then
      .subjects |= map(if .kind == "ServiceAccount" then .namespace = $ns else . end)
    else . end
  | if .kind == "Deployment" then
      (.metadata.annotations["narwhal.io/move-original-replicas"] // null) as $orig
      | (if $orig != null then .spec.replicas = ($orig | tonumber) else . end)
      | del(.metadata.annotations["narwhal.io/move-original-replicas"])
      | if $mesh == "true"
        then .spec.template.metadata.labels["istio.io/dataplane-mode"] = "none"
        else del(.spec.template.metadata.labels["istio.io/dataplane-mode"]) end
    else . end'

snapshot() { # KIND NAME -> $work/KIND-NAME.json, the object retargeted to $dst
  local kind="$1" name="$2"
  fetch "$kind" "$name" "$src" > "$work/raw.json" || die "$kind/$name missing in $src"
  jq --arg ns "$dst" --arg mesh "$mesh" "$clone_filter" "$work/raw.json" > "$work/$kind-$name.json"
}
create_from_snapshot() {
  local file="$work/$1-$2.json"
  if [[ "$execute" == true ]]; then
    echo "+ create $1/$2 in $dst"
    kube apply --server-side --force-conflicts --field-manager=narwhal-move -f "$file" >/dev/null
  else
    echo "PLAN: create $1/$2 in $dst (server-side dry-run)"
    kube apply --server-side --force-conflicts --field-manager=narwhal-move --dry-run=server -f "$file" >/dev/null
  fi
}
delete_old() { act kube -n "$src" delete "$1" "$2" --ignore-not-found --wait=false; }

# Subject lists: $1 = widen (old+new) or narrow (new only) the metrics-server SA entries.
set_subjects() { # KIND NAME NAMESPACE(or "") SA MODE
  local kind="$1" name="$2" ns="$3" sa="$4" mode="$5" subjects
  fetch "$kind" "$name" "$ns" > "$work/raw.json" || die "$kind/$name missing"
  subjects=$(jq -c --arg sa "$sa" --arg src "$src" --arg dst "$dst" --arg mode "$mode" '
    (.subjects // []) as $all
    | ($all | map(select(.kind == "ServiceAccount" and .name == $sa and .namespace == $dst))) as $has
    | (if ($has | length) > 0 then $all
       else $all + [{kind: "ServiceAccount", name: $sa, namespace: $dst}] end)
    | if $mode == "narrow"
        then map(select(((.kind == "ServiceAccount" and .name == $sa and .namespace == $src) | not)))
        else . end' "$work/raw.json")
  act kube patch "$kind" "$name" ${ns:+-n "$ns"} --type=merge -p "{\"subjects\":$subjects}"
}

wait_rollout() {
  act kube -n "$dst" rollout status "deploy/$1" --timeout="${timeout}s"
}
# SELECTOR KINDS: nothing of KINDS matching the label may remain in $src. After a scale-down
# only pods are awaited (the Deployment keeps its empty ReplicaSet); after a delete both go.
wait_gone() {
  [[ "$execute" == true ]] || { echo "PLAN: wait for $2 $1 to leave $src"; return 0; }
  local deadline=$((SECONDS + timeout))
  while ((SECONDS < deadline)); do
    if [[ "$(kube -n "$src" get "$2" -l "$1" -o json | jq '.items | length')" == 0 ]]; then
      return 0
    fi
    sleep "$poll"
  done
  die "$2 $1 still present in $src after ${timeout}s"
}

move_metrics_server() {
  local old=false new=false apis=v1beta1.metrics.k8s.io
  present deployment metrics-server "$src" && old=true
  present deployment metrics-server "$dst" && new=true
  [[ "$old" == true || "$new" == true ]] || die "metrics-server exists in neither $src nor $dst"
  echo "== metrics-server: $src -> $dst (old present=$old, new present=$new)"
  set_subjects clusterrolebinding metrics-server:system:auth-delegator "" metrics-server widen
  set_subjects clusterrolebinding system:metrics-server "" metrics-server widen
  # The auth-reader RoleBinding grants a kube-system Role and stays in kube-system.
  set_subjects rolebinding metrics-server-auth-reader kube-system metrics-server widen
  if [[ "$old" == true && "$new" == false ]]; then
    for kind in serviceaccount service deployment; do
      snapshot "$kind" metrics-server
      create_from_snapshot "$kind" metrics-server
    done
  fi
  wait_rollout metrics-server
  act kube patch apiservice "$apis" --type=merge -p "{\"spec\":{\"service\":{\"namespace\":\"$dst\"}}}"
  act kube wait --for=condition=Available "apiservice/$apis" --timeout="${timeout}s"
  if [[ "$execute" == true ]]; then
    local deadline=$((SECONDS + timeout))
    until kube top nodes >/dev/null 2>&1; do
      ((SECONDS < deadline)) || die "kubectl top nodes still failing after ${timeout}s"
      sleep "$poll"
    done
    echo "kubectl top nodes: OK"
  else
    echo "PLAN: kubectl top nodes must succeed"
  fi
  if [[ "$old" == true ]]; then
    for kind in deployment service serviceaccount; do delete_old "$kind" metrics-server; done
    wait_gone k8s-app=metrics-server pods,replicasets
  fi
  set_subjects clusterrolebinding metrics-server:system:auth-delegator "" metrics-server narrow
  set_subjects clusterrolebinding system:metrics-server "" metrics-server narrow
  set_subjects rolebinding metrics-server-auth-reader kube-system metrics-server narrow
}

approver_destination_ok() {
  local app
  if ! app=$(kube -n devtools get application kubelet-csr-approver -o json 2>/dev/null); then
    echo "Application devtools/kubelet-csr-approver not found: bootstrap-only install, skipping the Argo CD check"
    return 0
  fi
  [[ "$(jq -r '.spec.destination.namespace' <<<"$app")" == "$dst" ]] ||
    die "Application kubelet-csr-approver does not target $dst yet: publish the matching GitOps revision first (selfHeal would recreate the old objects)"
}

move_approver() {
  local old=false new=false sel=app.kubernetes.io/name=kubelet-csr-approver kind
  present deployment kubelet-csr-approver "$src" && old=true
  present deployment kubelet-csr-approver "$dst" && new=true
  [[ "$old" == true || "$new" == true ]] || die "kubelet-csr-approver exists in neither $src nor $dst"
  echo "== kubelet-csr-approver: $src -> $dst (old present=$old, new present=$new)"
  approver_destination_ok
  if [[ "$old" == true && "$new" == false ]]; then
    # D-MOVE-REPLICAS: the annotation survives a crash after the scale-down; the clone filter
    # restores it. Cost: one extra annotation on the old Deployment, deleted with it.
    local orig noted
    orig=$(fetch deployment kubelet-csr-approver "$src" | jq -r '.spec.replicas // 1')
    noted=$(fetch deployment kubelet-csr-approver "$src" |
      jq -r '.metadata.annotations["narwhal.io/move-original-replicas"] // ""')
    if [[ -z "$noted" && "$orig" != 0 ]]; then
      act kube -n "$src" patch deployment kubelet-csr-approver --type=merge \
        -p "{\"metadata\":{\"annotations\":{\"narwhal.io/move-original-replicas\":\"$orig\"}}}"
    fi
    for kind in serviceaccount role rolebinding service deployment; do
      snapshot "$kind" kubelet-csr-approver
    done
    # Never two approvers: the old Deployment drains before the new one is created.
    act kube -n "$src" scale deployment/kubelet-csr-approver --replicas=0
    wait_gone "$sel" pods
    for kind in serviceaccount role rolebinding service deployment; do
      create_from_snapshot "$kind" kubelet-csr-approver
    done
  fi
  if [[ "$new" == true ]]; then
    # D-MOVE-RESTORE: a destination Deployment left scaled to 0 by a crashed run in the other
    # direction (a --rollback after a crashed forward move) still carries the annotation; restore
    # it so the approver does not stay at 0. Cost: one extra GET. Escape hatch: scale by hand.
    local dst_noted
    dst_noted=$(fetch deployment kubelet-csr-approver "$dst" |
      jq -r '.metadata.annotations["narwhal.io/move-original-replicas"] // ""')
    if [[ -n "$dst_noted" ]]; then
      # Never two approvers: drain a surviving source copy before the destination scales back up.
      if [[ "$old" == true ]]; then
        act kube -n "$src" scale deployment/kubelet-csr-approver --replicas=0
        wait_gone "$sel" pods
      fi
      act kube -n "$dst" scale deployment/kubelet-csr-approver --replicas="$dst_noted"
      act kube -n "$dst" annotate deployment kubelet-csr-approver narwhal.io/move-original-replicas-
    fi
  fi
  # Cluster-scoped binding: replace the one ServiceAccount subject.
  act kube patch clusterrolebinding kubelet-csr-approver --type=merge \
    -p "{\"subjects\":[{\"kind\":\"ServiceAccount\",\"name\":\"kubelet-csr-approver\",\"namespace\":\"$dst\"}]}"
  wait_rollout kubelet-csr-approver
  if [[ "$old" == true ]]; then
    for kind in deployment service rolebinding role serviceaccount; do delete_old "$kind" kubelet-csr-approver; done
    wait_gone "$sel" pods,replicasets
  fi
}

verify_source_empty() {
  [[ "$execute" == true ]] || { echo "PLAN: verify no ${only/all/metrics-server|kubelet-csr-approver} objects remain in $src"; return 0; }
  local left deadline=$((SECONDS + timeout)) names='metrics-server|kubelet-csr-approver'
  [[ "$only" == all ]] || names="$only"
  while :; do
    left=$(kube -n "$src" get deployments,replicasets,pods,services,serviceaccounts,roles,rolebindings,endpoints -o json |
      jq -r --arg names "$names" '.items[] | select(.metadata.name | test("^(" + $names + ")($|-)"))
        | select(.metadata.name != "metrics-server-auth-reader") | "\(.kind)/\(.metadata.name)"')
    [[ -n "$left" ]] || break
    # Endpoints and ReplicaSets are garbage-collected asynchronously after the deletes.
    ((SECONDS < deadline)) || die "objects left in $src: $(tr '\n' ' ' <<<"$left")"
    sleep "$poll"
  done
  echo "no $names objects left in $src"
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
echo "mode: $([[ "$execute" == true ]] && echo EXECUTE || echo DRY-RUN) direction: $src -> $dst"
if [[ "$dst" == platform-system ]]; then
  present namespace platform-system || act kube create namespace platform-system
else
  present namespace "$dst" || die "namespace $dst missing"
fi
[[ "$only" != all && "$only" != metrics-server ]] || move_metrics_server
[[ "$only" != all && "$only" != kubelet-csr-approver ]] || move_approver
verify_source_empty
echo "done"
