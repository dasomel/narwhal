#!/usr/bin/env bash
# OpenBao re-initialization (last resort), one step per subcommand (#1148, #1154).
# Read docs/vagrant/disaster-recovery.md section 12 first. Run on the first control-plane node (also the NFS
# server) as the normal user, not with sudo. Nothing is deleted: the old data directory, Secret and snapshots are
# moved or copied aside and the PVC stays.
# The recorded phase is in ~/narwhal-bao-reinit/state. The unseal key and root token go only into mode 600 files
# there, to the pod on stdin and into the Secret openbao-init: never argv, output or xtrace.
set +ax
set -euo pipefail

VERSION=1.0.0
W=${HOME}/narwhal-bao-reinit
GATE_RECORD=${W}.gate   # D-REINIT-GATE: `gate` leaves it, `stop` requires it and runs the gate again.
SCRIPTS_DIR=${NARWHAL_SCRIPTS_DIR:-/home/vagrant/scripts}
BAD_KEY='invalid key|message authentication failed'
PHASE='' TS='' DIR='' SNAPWAS=''
DRY=no CORRUPT=no DISCARD=no

usage() {
  cat <<EOF
openbao-reinit.sh ${VERSION}
usage: openbao-reinit.sh <command> [--dry-run]
  gate [--data-is-corrupt]  check that re-initialization is allowed (may unseal a sealed OpenBao)
  stop                      stop Argo CD controller, unseal/snapshot CronJobs and OpenBao
  set-aside                 copy the old Secret and snapshots aside, move the old data directory
  init                      initialize the empty OpenBao; keys go to mode 600 files
  save                      unseal, write the Secret openbao-init, resume
  restore                   restore ./x.snap into the new OpenBao (first choice when data was lost)
  finish-restore            decide by which key opens OpenBao whether the restore happened
  configure                 recreate auth, policies and KV mounts (11-3 and 13-2)
  verify                    restart the pod, check auto-unseal, token and snapshot backup
  cleanup                   remove the plaintext key files
  undo [--discard-new-data] put the old data and Secret back (the flag is required after 'save')
  status                    show the recorded phase and the next step
  --help, --version
--dry-run changes nothing and shows what would run.
EOF
}

version_line() { echo "openbao-reinit.sh ${VERSION} (sha256 $( (sha256sum "$0" 2>/dev/null || shasum -a 256 "$0") | cut -c1-64))"; }

next_step() {
  case "$PHASE" in
    "") if [ -e "$W" ] && [ ! -f "$W/state" ]; then echo "rm -f $W/state.new; rmdir $W 뒤 gate"
        elif [ -f "$GATE_RECORD" ]; then echo "stop (gate 통과 기록 있음)"
        else echo "gate, 그다음 stop"; fi ;;
    stopping) echo "undo, 그 뒤 gate" ;;
    stopped) echo "set-aside" ;;
    init) echo "init" ;;
    save) echo "save" ;;
    done) echo "configure (스냅샷이 있으면 먼저 restore)" ;;
    restoring) echo "finish-restore" ;;
    restored) echo "verify, 그다음 cleanup" ;;
    *) echo "알 수 없는 PHASE: $W/state 를 확인합니다" ;;
  esac
}
refuse() { echo "중단: $* PHASE=${PHASE:-없음}. 다음: $(next_step)"; exit 1; }
need_phase() {   # need_phase <phase>...
  local p
  for p in "$@"; do [ "$PHASE" != "$p" ] || return 0; done
  refuse "지금 할 수 있는 명령이 아닙니다."
}
# D-REINIT-DRYRUN: a dry run checks the guards with read-only commands, then lists the commands instead.
plan() {
  [ "$DRY" = yes ] || return 0
  local line
  for line in "$@"; do echo "DRY-RUN: $line"; done
  echo "DRY-RUN: 아무것도 바꾸지 않았습니다."
  exit 0
}

set_phase() { printf 'TS=%q\nDIR=%q\nSNAPWAS=%q\nPHASE=%q\n' "$TS" "$DIR" "$SNAPWAS" "$1" > "$W/state.new" && mv "$W/state.new" "$W/state" && PHASE=$1; }
bao_state() {   # prints "<initialized> <sealed>", nothing when unreadable (bao status exits 2 while sealed)
  kubectl exec openbao-0 -n storage -- bao status -tls-skip-verify -format=json 2>/dev/null |
    python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["initialized"], d["sealed"])' 2>/dev/null || true
}
clean_key() {   # stdin: the Secret field; prints the key cleaned as the auto-unseal Job does. Call it only inside $( ).
  local k
  k=$(base64 -d | tr -d '[]" ' | cut -d, -f1) || return 1
  printf %s "$k"
}
wait_bao() { local _; for _ in {1..60}; do [ -n "$(bao_state)" ] && return 0; sleep 5; done; return 1; }
# shellcheck disable=SC2069  # stderr only: it names a wrong key; stdout is dropped
bao_unseal_stdin() { kubectl exec -i -n storage openbao-0 -- bao write -tls-skip-verify sys/unseal key=- 2>&1 >/dev/null; }
bao_lookup() {   # is the token on stdin one of this OpenBao?
  kubectl exec -i -n storage openbao-0 -- sh -c 'read -r BAO_TOKEN; export BAO_TOKEN
    bao token lookup -tls-skip-verify >/dev/null 2>&1'
}
token_ok() { local _; for _ in {1..6}; do bao_lookup < "$1" && return 0; sleep 5; done; return 1; }   # token_ok <file>
copy_secret() {   # copy_secret <from> <to>: values reach neither the screen nor a command line
  kubectl get secret "$1" -n storage -o json |
    python3 -c 'import json,sys; s=json.load(sys.stdin); print(json.dumps({"apiVersion":"v1","kind":"Secret","type":s["type"],"metadata":{"name":sys.argv[1],"namespace":"storage","labels":{"velero.io/exclude-from-backup":"true"}},"data":s["data"]}))' "$2" |
    if kubectl get secret "$2" -n storage >/dev/null 2>&1; then kubectl replace -f -; else kubectl create -f -; fi
}
resume_bao() {   # safe to run again; 1 when anything failed
  local rc=0
  kubectl scale statefulset openbao -n storage --replicas=1 || rc=1
  kubectl scale statefulset argocd-application-controller -n devtools --replicas=1 || rc=1
  kubectl patch cronjob openbao-auto-unseal -n storage -p '{"spec":{"suspend":false}}' || rc=1
  [ "$rc" = 0 ] || echo "중단: 재개하지 못한 것이 있습니다. 원인을 고치고 다시 실행합니다(save 뒤라면 configure나 verify, 되돌리는 중이면 undo)."
  return "$rc"
}
resume_snapshot() {   # openbao-snapshot back to what it was before `stop`
  [ -z "$SNAPWAS" ] || kubectl patch cronjob openbao-snapshot -n storage -p "{\"spec\":{\"suspend\":$SNAPWAS}}"
}

# Deletes nothing and moves nothing. $1 = yes when the operator says the data is corrupt. Sets DIR; 0 = may go on.
gate_check() {
  local corrupt=$1 pv share='' sub='' b64 state first key='' err='' rc=''
  pv=$(kubectl get pvc data-openbao-0 -n storage --ignore-not-found -o jsonpath='{.spec.volumeName}') || pv=''
  if [ -n "$pv" ]; then
    share=$(kubectl get pv "$pv" -o jsonpath='{.spec.csi.volumeAttributes.share}') || share=''
    sub=$(kubectl get pv "$pv" -o jsonpath='{.spec.csi.volumeAttributes.subDir}{.spec.csi.volumeAttributes.subdir}') || sub=''
  fi
  DIR=${share:-/srv/nfs/k8s}/${sub:-storage/data-openbao-0}
  if [ -e "$W" ]; then
    echo "중단: 이전 작업 폴더 $W 가 있습니다(PHASE=${PHASE:-없음}). 다음: $(next_step)"; return 1
  elif ! sudo test -d "${DIR%/*}"; then
    echo "중단: ${DIR%/*} 가 없습니다. NFS 서버 노드인지, NFS 디스크가 마운트됐는지 확인합니다."; return 1
  elif ! b64=$(kubectl get secret openbao-init -n storage --ignore-not-found -o jsonpath='{.data.unseal_keys_b64}'); then
    echo "중단: Secret openbao-init을 조회하지 못했습니다."; return 1
  fi
  state=$(bao_state)
  first=$state
  if [ "$state" = "True True" ]; then
    key=$(printf %s "$b64" | clean_key) || key=''
    if [ -n "$key" ]; then
      plan "kubectl exec -i -n storage openbao-0 -- bao write -tls-skip-verify sys/unseal key=-  # openbao-init의 키(stdin)" \
        "열리거나 키가 아닌 이유로 실패하면 중단, 키가 틀리면 통과 기록 $GATE_RECORD 를 남김"
      rc=0
      err=$(bao_unseal_stdin < <(printf %s "$key")) || rc=$?
      state=$(bao_state)
    fi
  fi
  case "$state" in
    "True False") echo "중단: OpenBao는 열려 있습니다(봉인뿐이었다면 지금 풀었습니다). 재초기화하지 않습니다."; return 1 ;;
    "True True")
      if [ -z "$key" ]; then
        echo "계속: openbao-init에 키가 없습니다. 오프라인 사본도 없는지 확인한 뒤 stop."
      elif [ "$rc" = 0 ]; then
        echo "중단: 키는 맞지만 아직 봉인입니다(키 조각이 더 필요). 나머지 조각으로 unseal합니다."; return 1
      elif grep -qE "$BAD_KEY|valid hex or base64" <<< "$err"; then
        echo "계속: openbao-init의 키로 열 수 없습니다(틀렸거나 형식이 깨짐). 오프라인 사본도 없으면 stop."
      else
        echo "중단: unseal이 키가 아닌 이유로 실패했습니다: $err"; return 1
      fi ;;
    "False True") echo "계속: OpenBao가 비어 있습니다. 다음: stop." ;;
    "")
      if sudo test -d "${DIR%/*}" && sudo test ! -e "$DIR/vault.db"; then
        echo "계속: 데이터 $DIR 가 없습니다. 다음: stop."
      elif [ "$corrupt" = yes ] && [ -z "$first" ]; then
        echo "계속: 손상으로 확인한 데이터를 옆으로 옮깁니다. 다음: stop."
      else
        echo "중단: 데이터는 있는데 상태를 읽지 못합니다. 'kubectl logs openbao-0 -n storage --tail=50'을 봅니다."
        echo "  파드·네트워크 문제면 먼저 고칩니다. 로그로 손상이 확실할 때만(예: failed to open bolt file) gate --data-is-corrupt를 실행합니다."
        return 1
      fi ;;
    *) echo "중단: 알 수 없는 상태: $state"; return 1 ;;
  esac
}

cmd_gate() {
  [ "$DRY" = yes ] || rm -f "$GATE_RECORD"
  [ -z "$PHASE" ] || refuse "이미 진행 중입니다."
  gate_check "$CORRUPT" || exit 1
  plan "gate 통과. 실제 실행은 통과 기록 $GATE_RECORD 를 남김"
  ( umask 077; echo "$CORRUPT" > "$GATE_RECORD" )
  echo "DIR=$DIR"
}

cmd_stop() {
  local corrupt
  [ -z "$PHASE" ] || refuse "gate를 통과한 상태가 아닙니다."
  [ -f "$GATE_RECORD" ] || refuse "gate 통과 기록이 없습니다."
  read -r corrupt < "$GATE_RECORD"
  plan "gate 검사를 다시 실행(통과해야 계속)" "mkdir -m 700 $W" \
    "kubectl scale statefulset argocd-application-controller -n devtools --replicas=0  # 모든 Argo CD 동기화가 멈춤" \
    "kubectl patch cronjob openbao-auto-unseal -n storage  # suspend" \
    "kubectl patch cronjob openbao-snapshot -n storage  # suspend (있을 때)" \
    "kubectl scale statefulset openbao -n storage --replicas=0"
  gate_check "$corrupt" || { rm -f "$GATE_RECORD"; exit 1; }
  rm -f "$GATE_RECORD"
  if mkdir -m 700 "$W" && TS=$(date -u +%Y%m%d%H%M%S) &&
    SNAPWAS=$(kubectl get cronjob openbao-snapshot -n storage --ignore-not-found -o jsonpath='{.spec.suspend}') &&
    set_phase stopping &&
    kubectl scale statefulset argocd-application-controller -n devtools --replicas=0 &&
    kubectl wait --for=delete pod/argocd-application-controller-0 -n devtools --timeout=120s &&
    kubectl patch cronjob openbao-auto-unseal -n storage -p '{"spec":{"suspend":true}}' &&
    { [ -z "$SNAPWAS" ] || kubectl patch cronjob openbao-snapshot -n storage -p '{"spec":{"suspend":true}}'; } &&
    kubectl scale statefulset openbao -n storage --replicas=0 &&
    kubectl wait --for=delete pod/openbao-0 -n storage --timeout=180s && set_phase stopped; then
    echo "계속: set-aside."
  else
    echo "중단: undo를 실행합니다."; exit 1
  fi
}

# D-REINIT-SNAPCOPY: one snapshot copy per procedure (TS). It is renamed only when complete, so an interrupted
# copy is finished by the next run.
copy_snapshots() {
  local snap=${DIR%/*}/openbao-snapshots copy
  copy=$snap.old-$TS
  sudo test -d "$snap" || return 0
  if ! sudo test -d "$copy"; then
    sudo mkdir -p "$copy.partial" && sudo cp -a "$snap/." "$copy.partial/" && sudo mv "$copy.partial" "$copy" || return 1
  fi
  echo "스냅샷 사본: $copy ($(sudo du -sh "$copy" | cut -f1))"
}

cmd_set_aside() {
  local pod have
  need_phase stopped
  if ! pod=$(kubectl get pod openbao-0 -n storage --ignore-not-found -o name) || [ -n "$pod" ]; then
    refuse "openbao-0이 있거나 조회하지 못했습니다."
  fi
  plan "kubectl create/replace Secret openbao-init-old-$TS (openbao-init이 있을 때)" \
    "sudo cp -a ${DIR%/*}/openbao-snapshots -> openbao-snapshots.old-$TS (한 번만)" \
    "sudo mv $DIR $DIR.old-$TS (아직 안 옮겼을 때)" "sudo install -d -o nobody -g nogroup -m 777 $DIR"
  if have=$(kubectl get secret openbao-init -n storage --ignore-not-found -o name) &&
    { [ -z "$have" ] || copy_secret openbao-init "openbao-init-old-$TS"; } &&
    copy_snapshots &&
    { sudo test -d "$DIR.old-$TS" ||
      { { sudo test -d "$DIR" || sudo install -d "$DIR"; } && sudo mv "$DIR" "$DIR.old-$TS"; }; } &&
    sudo install -d -o nobody -g nogroup -m 777 "$DIR" && set_phase init; then
    echo "계속: init. 옛 데이터: $DIR.old-$TS"
    echo "nfs-quota-agent의 자동 정리(cleanup-dry-run=false)나 웹 UI의 고아 삭제를 켰다면 끝날 때까지 끄세요."
  else
    echo "중단: 원인을 고쳐 set-aside를 다시 실행하거나 undo를 실행합니다."; exit 1
  fi
}

cmd_init() {
  [ "$PHASE" != init ] || [ ! -s "$W/init.json" ] || refuse "init.json이 있으면 덮어쓰지 않습니다."
  need_phase init
  plan "kubectl scale statefulset openbao -n storage --replicas=1" \
    "kubectl exec openbao-0 -n storage -- bao operator init (결과는 $W/init.json, 600)"
  if ! { kubectl scale statefulset openbao -n storage --replicas=1 && wait_bao && [ "$(bao_state)" = "False True" ]; }; then
    echo "중단: 빈 OpenBao가 아닙니다($(bao_state)). undo를 실행합니다."; exit 1
  elif set_phase save; then
    ( umask 077; kubectl exec openbao-0 -n storage -- bao operator init -tls-skip-verify \
        -key-shares=1 -key-threshold=1 -format=json > "$W/init.json" ) || true
    [ -s "$W/init.json" ] || rm -f "$W/init.json"
    echo "계속: save."
  fi
}

cmd_save() {
  need_phase save
  if [ ! -s "$W/init.json" ]; then
    if [ "$(bao_state)" = "False True" ]; then
      plan "PHASE를 init으로 되돌림"
      set_phase init; echo "중단: init이 되지 않았습니다. init을 다시 실행합니다."
    else echo "중단: 초기화됐는데 키 출력이 없습니다. undo를 실행합니다."; fi
    exit 1
  fi
  plan "$W/init.json -> $W/key, $W/token (600)" \
    "kubectl exec -i -n storage openbao-0 -- bao write sys/unseal key=-" \
    "kubectl create/replace secret generic openbao-init -n storage" \
    "kubectl label secret openbao-init -n storage velero.io/exclude-from-backup=true" \
    "kubectl scale statefulset openbao -n storage --replicas=1" \
    "kubectl scale statefulset argocd-application-controller -n devtools --replicas=1" \
    "kubectl patch cronjob openbao-auto-unseal -n storage  # resume"
  [ -s "$W/key" ] && [ -s "$W/token" ] ||
    ( umask 077; python3 -c 'import json,sys; w=sys.argv[1]; d=json.load(open(w+"/init.json")); open(w+"/key","w").write(d["unseal_keys_b64"][0]); open(w+"/token","w").write(d["root_token"])' "$W" ) || true
  wait_bao || true
  [ "$(bao_state)" != "True True" ] || bao_unseal_stdin < "$W/key" || true
  if [ -s "$W/key" ] && [ "$(bao_state)" = "True False" ] && token_ok "$W/token" &&
    kubectl create secret generic openbao-init -n storage --from-file=unseal_keys_b64="$W/key" \
      --from-file=root_token="$W/token" --dry-run=client -o yaml |
      if kubectl get secret openbao-init -n storage >/dev/null 2>&1; then kubectl replace -f -; else kubectl create -f -; fi &&
    kubectl label secret openbao-init -n storage velero.io/exclude-from-backup=true --overwrite &&
    kubectl get secret openbao-init -n storage -o jsonpath='{.data.unseal_keys_b64}' | base64 -d | cmp -s - "$W/key" &&
    kubectl get secret openbao-init -n storage -o jsonpath='{.data.root_token}' | base64 -d | cmp -s - "$W/token" &&
    set_phase 'done'; then
    resume_bao || exit 1
    echo "계속: openbao-init에 새 값을 저장했습니다. 오프라인 사본을 새로 만드세요. 다음: $(next_step)"
  else
    echo "중단: openbao-init을 저장하지 않았거나 확인하지 못했습니다. $W 를 지우지 말고 save를 다시 실행합니다."; exit 1
  fi
}

cmd_restore() {
  need_phase 'done'
  [ -s x.snap ] || refuse "현재 디렉터리에 x.snap이 없어 복원을 시작하지 않았습니다."
  plan "kubectl cp x.snap storage/openbao-0:/tmp/restore.snap" \
    "kubectl exec -i -n storage openbao-0 -- bao operator raft snapshot restore -force (토큰은 stdin)"
  if [ -s "$W/token" ] && [ "$(bao_state)" = "True False" ] &&
    kubectl get secret "openbao-init-old-$TS" -n storage -o name >/dev/null &&
    kubectl cp x.snap storage/openbao-0:/tmp/restore.snap && set_phase restoring; then
    if kubectl exec -i -n storage openbao-0 -- sh -c 'read -r BAO_TOKEN; export BAO_TOKEN
      bao operator raft snapshot restore -tls-skip-verify -force /tmp/restore.snap' < "$W/token"; then
      echo "restore 명령은 성공했습니다."
    else
      echo "restore 명령이 실패했습니다."
    fi
    echo "계속: 성공이든 실패든 finish-restore를 실행합니다."
  else
    echo "중단: 복원을 시작하지 않았습니다(token 파일, OpenBao 상태, openbao-init-old-$TS 를 확인)."; exit 1
  fi
}

# D-REINIT-WHICHKEY: whether the restore happened is decided by the key that opens OpenBao, not by the exit status.
cmd_finish_restore() {
  local key which='' err='' err2='' token='' rc=1
  need_phase restoring
  plan "kubectl patch cronjob openbao-auto-unseal -n storage  # suspend" \
    "kubectl delete pod openbao-0 -n storage" \
    "kubectl exec -i -n storage openbao-0 -- bao write sys/unseal key=-  # 원본 키, 그다음 새 키" \
    "원본 키로 열리면 kubectl replace secret openbao-init (openbao-init-old-$TS), rm -f x.snap" \
    "kubectl scale statefulset openbao -n storage --replicas=1" \
    "kubectl scale statefulset argocd-application-controller -n devtools --replicas=1" \
    "kubectl patch cronjob openbao-auto-unseal -n storage  # resume"
  if kubectl patch cronjob openbao-auto-unseal -n storage -p '{"spec":{"suspend":true}}' &&
    kubectl delete pod openbao-0 -n storage --ignore-not-found && wait_bao &&
    key=$(kubectl get secret "openbao-init-old-$TS" -n storage -o jsonpath='{.data.unseal_keys_b64}' | clean_key) && [ -n "$key" ]; then
    if [ "$(bao_state)" = "True False" ]; then   # an unseal Job started before the suspend used openbao-init's key
      [ "$(kubectl get secret openbao-init -n storage -o jsonpath='{.data.unseal_keys_b64}' | clean_key)" = "$key" ] &&
        which=old || which=new
    else
      err=$(bao_unseal_stdin < <(printf %s "$key")) || true
      if [ "$(bao_state)" = "True False" ]; then which=old
      else
        err2=$(bao_unseal_stdin < "$W/key") || true
        if [ "$(bao_state)" = "True False" ]; then which=new
        elif grep -qE "$BAD_KEY" <<< "$err" && grep -qE "$BAD_KEY" <<< "$err2"; then which=neither; fi
      fi
    fi
    case "$which" in
      old)
        if copy_secret "openbao-init-old-$TS" openbao-init && set_phase restored && rm -f x.snap; then
          rc=0
          echo "계속: restored. openbao-init은 원본입니다. 복원 직후에는 configure가 필요 없습니다(설정은 스냅샷에 있음). 다음: verify."
        else
          echo "중단: openbao-init을 원본으로 돌리지 못했습니다. finish-restore를 다시 실행합니다."
        fi
        for _ in {1..6}; do
          kubectl get secret openbao-init -n storage -o jsonpath='{.data.root_token}' | base64 -d | bao_lookup && { token=ok; break; }
          sleep 5
        done
        [ "$token" = ok ] || echo "경고: 원본 root 토큰이 동작하지 않습니다. 데이터와 자동 unseal은 정상이고 토큰은 configure에만 필요합니다(복원 직후에는 필요 없음).
  토큰이 필요하면 SSO로 cluster-admin 로그인한 토큰과 unseal 키로 bao operator generate-root를 실행해 새 토큰을 만들고 openbao-init에 저장합니다(문서 12절).
  SSO를 쓸 수 없으면: unseal 키만으로 하는 generate-root는 기본 설정에서 거부됩니다(listener disable_unauthed_generate_root_endpoints=false 필요)." ;;
      new) set_phase 'done'; echo "중단: 복원되지 않았습니다. openbao-init은 새 값 그대로입니다. 원인을 고쳐 restore를 다시 실행합니다." ;;
      neither) echo "중단: 원본 키와 새 키로 모두 열리지 않습니다. 잘못된 스냅샷입니다. undo --discard-new-data, 그 뒤 gate." ;;
      *) echo "중단: 키를 확인하지 못했습니다($err $err2). finish-restore를 다시 실행합니다." ;;
    esac
    key=''
  else
    echo "중단: 파드 또는 openbao-init-old-$TS 를 읽지 못했습니다. finish-restore를 다시 실행합니다."
  fi
  resume_bao || rc=1
  exit "$rc"
}

cmd_configure() {
  local sso ep
  need_phase 'done' restored
  sso=$(kubectl get keycloak -n iam -o jsonpath='{.items[0].spec.hostname.hostname}') || sso=''
  ep=$(kubectl get configmap kubeadm-config -n kube-system -o jsonpath='{.data.ClusterConfiguration}' |
    sed -n 's/^controlPlaneEndpoint: *//p' | tr -d '"') || ep=''
  export DOMAIN=${sso#https://keycloak.} VIP_ADDRESS=${ep%:*}
  echo "DOMAIN=$DOMAIN VIP_ADDRESS=$VIP_ADDRESS"
  plan "kubectl scale statefulset openbao -n storage --replicas=1" \
    "kubectl scale statefulset argocd-application-controller -n devtools --replicas=1" \
    "kubectl patch cronjob openbao-auto-unseal -n storage  # resume" \
    "bash $SCRIPTS_DIR/cluster/11-3-keycloak-clients.sh" "bash $SCRIPTS_DIR/cluster/13-2-narwhal-portal-bindings.sh"
  if resume_bao && [ "$sso" = "https://keycloak.$DOMAIN" ] && [ -n "$VIP_ADDRESS" ]; then
    bash "$SCRIPTS_DIR/cluster/11-3-keycloak-clients.sh" &&      # OIDC auth, cluster-admin policy and group
      bash "$SCRIPTS_DIR/cluster/13-2-narwhal-portal-bindings.sh" || exit 1 # secret/ KV, kubernetes auth, portal/backup policies
    echo "계속: verify."
  else
    refuse "재개 실패, 또는 DOMAIN·VIP_ADDRESS를 읽지 못했습니다."
  fi
}

run_job() {   # run_job <name prefix> <cronjob> <timeout>
  local job rc=0
  job=$1-$(date -u +%H%M%S)
  kubectl create job "$job" --from="cronjob/$2" -n storage || rc=1
  kubectl wait --for=condition=complete "job/$job" -n storage --timeout="$3" || rc=1
  kubectl logs "job/$job" -n storage || rc=1
  return "$rc"
}

cmd_verify() {
  local rc=0
  need_phase 'done' restored
  plan "kubectl scale statefulset openbao -n storage --replicas=1" \
    "kubectl scale statefulset argocd-application-controller -n devtools --replicas=1" \
    "kubectl patch cronjob openbao-auto-unseal -n storage  # resume" \
    "kubectl delete pod openbao-0 -n storage" "kubectl create job (openbao-auto-unseal 확인)" \
    "kubectl patch cronjob openbao-snapshot -n storage  # stop 전 상태로" "kubectl create job (openbao-snapshot, 켠 클러스터만)"
  resume_bao || refuse "재개하지 못했습니다."
  kubectl delete pod openbao-0 -n storage --ignore-not-found || rc=1
  wait_bao || rc=1
  run_job bao-verify openbao-auto-unseal 120s || rc=1   # unseal OK (or: already unsealed)
  bao_state                                             # True False
  if kubectl get secret openbao-init -n storage -o jsonpath='{.data.root_token}' | base64 -d | bao_lookup; then echo "root 토큰 OK"; else echo "root 토큰 확인 실패"; rc=1; fi
  resume_snapshot || rc=1
  if kubectl get configmap openbao-backup-recipient -n storage >/dev/null 2>&1; then
    run_job bao-snapshot openbao-snapshot 600s || rc=1   # snapshot OK
  fi
  if [ "$rc" = 0 ]; then
    echo "계속: https://openbao.<도메인>에 SSO로 로그인해 본 뒤 cleanup."
  else
    echo "중단: 위 출력에서 실패한 것을 고치고 verify를 다시 실행합니다."
  fi
  exit "$rc"
}

cmd_cleanup() {
  need_phase 'done' restored
  if [ "$(kubectl get cronjob openbao-auto-unseal -n storage -o jsonpath='{.spec.suspend}')" = false ] &&
    [ "$(kubectl get cronjob openbao-snapshot -n storage --ignore-not-found -o jsonpath='{.spec.suspend}')" = "$SNAPWAS" ] &&
    [ "$(kubectl get statefulset argocd-application-controller -n devtools -o jsonpath='{.status.readyReplicas}')" = 1 ]; then
    plan "rm -f $W/{init.json,key,token,state}; rmdir $W"
    rm -f "$W/init.json" "$W/key" "$W/token" "$W/state" && rmdir "$W"
    echo "평문 키 파일을 지웠습니다. .old-* 디렉터리와 openbao-init-old-*는 옛 키를 못 찾는다고 정한 뒤 지웁니다."
  else
    refuse "자동 unseal, 스냅샷 CronJob, Argo CD controller가 돌아오지 않았습니다. verify부터 다시 봅니다."
  fi
}

cmd_undo() {
  local old='' have=''
  [ "$DRY" = yes ] || rm -f "$GATE_RECORD"
  if [ -z "$PHASE" ]; then
    plan "옮긴 것이 없어 재개만 함: openbao와 argocd-application-controller를 1로, openbao-auto-unseal 재개"
    echo "작업 폴더가 없어 옮긴 것이 없습니다. 재개만 합니다."
    resume_bao || exit 1
    return 0
  fi
  case "$PHASE" in
    done|restoring|restored)
      [ "$DISCARD" = yes ] || refuse "새 OpenBao에 쓴 값을 버리려면 undo --discard-new-data를 실행합니다." ;;
  esac
  plan "kubectl scale statefulset argocd-application-controller -n devtools --replicas=0" \
    "kubectl scale statefulset openbao -n storage --replicas=0" \
    "sudo mv $DIR $DIR.failed-$TS; sudo mv $DIR.old-$TS $DIR (옮긴 데이터가 있을 때)" \
    "kubectl create/replace Secret openbao-init (openbao-init-old-$TS가 있을 때)" \
    "kubectl scale statefulset openbao -n storage --replicas=1" \
    "kubectl scale statefulset argocd-application-controller -n devtools --replicas=1" \
    "kubectl patch cronjob openbao-auto-unseal -n storage  # resume" \
    "kubectl patch cronjob openbao-snapshot -n storage  # stop 전 상태로" "mv $W $W.aborted-$TS"
  if kubectl scale statefulset argocd-application-controller -n devtools --replicas=0 &&
    kubectl wait --for=delete pod/argocd-application-controller-0 -n devtools --timeout=120s &&
    kubectl scale statefulset openbao -n storage --replicas=0 &&
    kubectl wait --for=delete pod/openbao-0 -n storage --timeout=180s &&
    { ! sudo test -d "$DIR.old-$TS" ||
      { { ! sudo test -d "$DIR" || sudo mv "$DIR" "$DIR.failed-$TS"; } && sudo mv "$DIR.old-$TS" "$DIR"; }; } &&
    old=$(kubectl get secret "openbao-init-old-$TS" -n storage --ignore-not-found -o name) &&
    { [ -z "$old" ] || copy_secret "openbao-init-old-$TS" openbao-init; } &&
    have=$(kubectl get secret openbao-init -n storage --ignore-not-found -o name) &&
    resume_bao && resume_snapshot && mv "$W" "$W.aborted-$TS"; then
    echo "되돌렸습니다. 버린 새 데이터: $DIR.failed-$TS, 그 키: $W.aborted-$TS/init.json (있는 경우)"
    # set-aside copies openbao-init before it records `init`, so from there on no copy means there was no Secret.
    if [ -z "$have" ]; then
      echo "openbao-init이 없습니다. 옛 데이터는 맞는 키(오프라인 사본)로 unseal합니다."
    elif [ -n "$old" ]; then
      echo "OpenBao가 봉인된 채면 옛 데이터의 맞는 키로 unseal합니다. openbao-init에는 재초기화 전 값이 있습니다."
    elif [ "$PHASE" = stopping ] || [ "$PHASE" = stopped ]; then
      echo "OpenBao가 봉인된 채면 옛 데이터의 맞는 키로 unseal합니다. openbao-init은 바꾸지 않았습니다."
    else
      echo "openbao-init에 있는 값은 버린 새 데이터의 것이라 옛 데이터를 열지 못합니다(재초기화 전에는 이 Secret이 없었음). 맞는 키로 unseal합니다."
    fi
    echo "옛 데이터가 열리고 새 데이터가 필요 없으면: rm -f $W.aborted-$TS/{init.json,key,token}"
  else
    echo "중단: 되돌리지 못했습니다. 원인을 고치고 undo를 다시 실행합니다."
    resume_bao || true
    exit 1
  fi
}

cmd_status() {
  echo "PHASE=${PHASE:-없음}"
  [ -z "$PHASE" ] || echo "TS=$TS DIR=$DIR"
  echo "bao status (initialized sealed): $(bao_state)"
  echo "다음: $(next_step)"
}

tmp_cleanup() {   # an empty init.json is no init; state.new is a half-written state file. Keys are never removed here.
  rm -f "$W/state.new"
  [ -s "$W/init.json" ] || rm -f "$W/init.json"
}

main() {
  local cmd=''
  while [ $# -gt 0 ]; do
    case "$1" in
      --help|-h) usage; exit 0 ;;
      --version) version_line; exit 0 ;;
      --dry-run) DRY=yes ;;
      --data-is-corrupt) CORRUPT=yes ;;
      --discard-new-data) DISCARD=yes ;;
      gate|stop|set-aside|init|save|restore|finish-restore|configure|verify|cleanup|undo|status)
        [ -z "$cmd" ] || { usage >&2; exit 2; }
        cmd=$1 ;;
      *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
  done
  [ -n "$cmd" ] || { usage >&2; exit 2; }
  [ "$CORRUPT" = no ] || [ "$cmd" = gate ] || { echo "--data-is-corrupt is for gate only" >&2; exit 2; }
  [ "$DISCARD" = no ] || [ "$cmd" = undo ] || { echo "--discard-new-data is for undo only" >&2; exit 2; }
  version_line
  # Another user has another HOME, so would not see the recorded phase.
  [ -z "${SUDO_USER:-}" ] || { echo "중단: sudo 없이 실행합니다(작업 폴더가 사용자 HOME에 있습니다)."; exit 1; }
  # shellcheck source=/dev/null
  [ ! -f "$W/state" ] || . "$W/state"
  [ "$DRY" = yes ] || [ "$cmd" = status ] || trap tmp_cleanup EXIT
  "cmd_${cmd//-/_}"
}

main "$@"
