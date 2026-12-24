#!/usr/bin/env bash
# OpenBao re-initialization (last resort), one step per subcommand (#1148, #1154).
# Read docs/vagrant/disaster-recovery.md section 12 first. Run on the first control-plane node (also the NFS
# server): as vagrant on Vagrant, as root (`sudo -i`) on Kakao. Nothing is deleted: the old data directory, Secret
# and snapshots are moved or copied aside and the PVC stays.
# The recorded phase is in /home/vagrant/narwhal-bao-reinit/state. The unseal key and root token go only into mode 600 files
# there, to the pod on stdin and into the Secret openbao-init: never argv, output or xtrace.
set +ax
set -euo pipefail

VERSION=1.0.0
# D-REINIT-WORKDIR: one work directory for every user, so nobody starts a second procedure beside a running one.
W=${NARWHAL_BAO_WORKDIR:-/home/vagrant/narwhal-bao-reinit}
# The kubeconfig the install scripts use (11-3 and 13-2 set it themselves).
NODE_KUBECONFIG=${NARWHAL_KUBECONFIG:-/home/vagrant/.kube/config-local}
# D-REINIT-GATE: `gate` records when it passed; `stop` requires a record younger than GATE_TTL and runs the gate
# again. It keeps no override: --data-is-corrupt is given to both.
GATE_RECORD=${W}.gate
GATE_TTL=1800
MIN_FREE_KB=51200
SCRIPTS_DIR=${NARWHAL_SCRIPTS_DIR:-/home/vagrant/scripts}
BAD_KEY='invalid key|message authentication failed'
DIR_FORM='^/[A-Za-z0-9._/-]+$'   # what the state file may name
# 32 or 33 bytes as base64 or hex, and a service token: what `old-key` accepts.
KEY_FORM='^([A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{44}|[0-9a-fA-F]{64}|[0-9a-fA-F]{66})$'
TOKEN_FORM='^s\.[A-Za-z0-9._-]{20,}$'
PHASE='' TS='' DIR='' SNAPWAS='' UNDOFROM='' SNAPFILE='' KEPT=''
DRY=no CORRUPT=no DISCARD=no VIA_CORRUPT=no

usage() {
  cat <<EOF
openbao-reinit.sh ${VERSION}
usage: openbao-reinit.sh <command> [--dry-run]
  gate [--data-is-corrupt]  check that re-initialization is allowed (may unseal a sealed OpenBao)
  stop [--data-is-corrupt]  within 30 minutes of gate: stop Argo CD controller, unseal/snapshot CronJobs, OpenBao
  set-aside                 copy the old Secret and snapshots aside, move the old data directory
  init                      initialize the empty OpenBao; keys go to mode 600 files
  save                      unseal, write the Secret openbao-init, resume
  old-key                   make openbao-init-old-<TS> from the offline copy (hidden prompts, or 2 lines on stdin)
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

record_valid() {   # gate passed less than GATE_TTL seconds ago
  local at='' age
  [ -f "$GATE_RECORD" ] || return 1
  read -r at 2>/dev/null < "$GATE_RECORD" || true
  [[ "$at" =~ ^[1-9][0-9]*$ ]] || return 1
  age=$(($(date +%s) - at))
  [ "$age" -ge 0 ] && [ "$age" -lt "$GATE_TTL" ]
}
next_step() {
  case "$PHASE" in
    "") if [ -e "$W" ] && [ ! -f "$W/state" ]; then echo "rm -f $W/state.new; rmdir $W 뒤 gate"
        elif record_valid; then echo "stop (gate 통과 기록 있음, 30분 동안 유효)"
        else echo "gate, 그다음 stop"; fi ;;
    stopping) echo "undo, 그 뒤 gate" ;;
    stopped) echo "set-aside" ;;
    init) echo "init" ;;
    save) if [ -s "$W/init.json" ]; then echo "save"
        else case "$(bao_state)" in
            "False True") echo "save (init이 안 됐으므로 init 단계로 되돌립니다)" ;;
            "True "*) echo "undo (초기화됐는데 키 출력이 없음)" ;;
            *) echo "openbao-0을 확인한 뒤 status를 다시 (급하면 undo: 옛 데이터는 그대로)" ;;
          esac
        fi ;;
    done) echo "configure (스냅샷이 있으면 먼저 restore)" ;;
    restoring) echo "finish-restore" ;;
    restored) echo "verify, 그다음 cleanup" ;;
    undoing) case "$UNDOFROM" in
        done|restoring|restored) echo "undo --discard-new-data" ;;
        *) echo "undo" ;;
      esac ;;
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

set_phase() {   # written whole or not at all; on failure the phase stays as it was
  if { { printf 'TS=%s\nDIR=%s\nSNAPWAS=%s\nPHASE=%s\n' "$TS" "$DIR" "$SNAPWAS" "$1" &&
      { [ "$1" != undoing ] || printf 'UNDOFROM=%s\n' "$UNDOFROM"; } &&
      { [ -z "$SNAPFILE" ] || printf 'SNAPFILE=%s\n' "$SNAPFILE"; } &&
      { [ -z "$KEPT" ] || printf 'KEPT=%s\n' "$KEPT"; }; } > "$W/state.new" &&
      mv "$W/state.new" "$W/state"; } 2>/dev/null; then
    PHASE=$1
  else
    echo "중단: 단계 $1 을 $W/state 에 기록하지 못했습니다(디스크 공간·권한 확인). 기록은 ${PHASE:-없음} 그대로입니다."
    echo "  공간을 만든 뒤 status가 알려 주는 명령을 실행합니다. 그때까지 멈춘 것(OpenBao, Argo CD)은 멈춰 있습니다."
    return 1
  fi
}
known_phase() { case "$1" in stopping|stopped|init|save|done|restoring|restored|undoing) ;; *) return 1 ;; esac; }
# D-REINIT-STATE: the state file is parsed, never sourced. 1 = the work directory exists but does not say where the
# procedure is: then nothing may run.
read_state() {
  local line key value bad=no seen=' '
  [ -e "$W" ] || return 0
  if [ ! -f "$W/state" ]; then   # `stop` died before its first record: nothing was changed
    [ -z "$(find "$W" -mindepth 1 ! -name state.new)" ] && return 0
    return 1
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    key=${line%%=*} value=${line#*=}
    [ "$value" != "''" ] || value=''
    [[ "$seen" != *" $key "* ]] || bad=yes
    seen+="$key "
    case "$key" in
      TS) TS=$value ;;
      DIR) DIR=$value ;;
      SNAPWAS) SNAPWAS=$value ;;
      PHASE) PHASE=$value ;;
      UNDOFROM) UNDOFROM=$value ;;
      SNAPFILE) SNAPFILE=$value ;;
      KEPT) KEPT=$value ;;
      *) bad=yes ;;
    esac
  done < "$W/state"
  [[ "$TS" =~ ^[0-9]+$ ]] && [[ "$DIR" =~ $DIR_FORM ]] || bad=yes
  case "$SNAPWAS" in ""|true|false) ;; *) bad=yes ;; esac
  known_phase "$PHASE" || bad=yes
  [ "$PHASE" != undoing ] || known_phase "$UNDOFROM" || bad=yes
  [ -z "$SNAPFILE" ] || { [[ "$SNAPFILE" =~ $DIR_FORM ]] && [[ "$SNAPFILE" == */x.snap ]]; } || bad=yes
  [ -z "$KEPT" ] || [ "$KEPT" = none ] || [[ "$KEPT" =~ ^openbao-init-old-[0-9]+-prev[0-9]+$ ]] || bad=yes
  [ "$bad" = no ]
}
data_dir() {   # sets DIR to the NFS directory of the data PVC; 1 when the cluster could not be asked
  local pv share='' sub=''
  pv=$(kubectl get pvc data-openbao-0 -n storage --ignore-not-found -o jsonpath='{.spec.volumeName}') || return 1
  if [ -n "$pv" ]; then
    share=$(kubectl get pv "$pv" -o jsonpath='{.spec.csi.volumeAttributes.share}') || return 1
    sub=$(kubectl get pv "$pv" -o jsonpath='{.spec.csi.volumeAttributes.subDir}{.spec.csi.volumeAttributes.subdir}') || return 1
  fi
  DIR=${share:-/srv/nfs/k8s}/${sub:-storage/data-openbao-0}
}
report_damaged() {
  [[ "$DIR" =~ $DIR_FORM ]] || data_dir || DIR=/srv/nfs/k8s/storage/data-openbao-0
  echo "중단: $W 에 올바른 PHASE가 없습니다(state 파일이 없거나 비었거나 손상). 아무것도 바꾸지 않았습니다."
  echo "$W 의 파일:"; ls -A "$W" || true
  echo "옆에 남은 데이터 디렉터리:"
  sudo find "${DIR%/*}" -maxdepth 1 \( -name "${DIR##*/}.old-*" -o -name "${DIR##*/}.failed-*" \) || true
  echo "옆에 남은 Secret:"; kubectl get secret -n storage -o name | grep openbao-init-old- || true
  echo "문서 12절의 '진행 상태'를 보고 $W/state 를 고칩니다. 이 폴더와 위의 것들을 지우지 마세요."
}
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
    python3 -c 'import json,sys; s=json.load(sys.stdin); print(json.dumps({"apiVersion":"v1","kind":"Secret","type":s.get("type","Opaque"),"metadata":{"name":sys.argv[1],"namespace":"storage","labels":{"velero.io/exclude-from-backup":"true"}},"data":s.get("data",{})}))' "$2" |
    if kubectl get secret "$2" -n storage >/dev/null 2>&1; then kubectl replace -f -; else kubectl create -f -; fi
}
resume_bao() {   # safe to run again; 1 when anything failed
  local rc=0
  kubectl scale statefulset openbao -n storage --replicas=1 || rc=1
  kubectl scale statefulset argocd-application-controller -n devtools --replicas=1 || rc=1
  kubectl patch cronjob openbao-auto-unseal -n storage -p '{"spec":{"suspend":false}}' || rc=1
  [ "$rc" = 0 ] || echo "중단: 재개하지 못한 것이 있습니다. 원인을 고친 뒤 status가 알려 주는 명령을 실행합니다."
  return "$rc"
}
resume_snapshot() {   # openbao-snapshot back to what it was before `stop`
  [ -z "$SNAPWAS" ] || kubectl patch cronjob openbao-snapshot -n storage -p "{\"spec\":{\"suspend\":$SNAPWAS}}"
}

# Deletes nothing and moves nothing. $1 = yes when the operator says the data is corrupt. Sets DIR; 0 = may go on.
gate_check() {
  local corrupt=$1 b64 state first key='' err='' rc=''
  data_dir || { echo "중단: PVC data-openbao-0이나 그 PV를 조회하지 못했습니다."; return 1; }
  if [[ ! "$DIR" =~ $DIR_FORM ]]; then
    echo "중단: 데이터 경로에 이 스크립트가 기록할 수 없는 문자가 있습니다: $DIR"; return 1
  elif [ -e "$W" ]; then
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
        "열리거나 키가 아닌 이유로 실패하면 중단, 키가 틀리면 계속"
      rc=0
      err=$(bao_unseal_stdin < <(printf %s "$key")) || rc=$?
      state=$(bao_state)
    fi
  fi
  case "$state" in
    "True False") echo "중단: OpenBao는 열려 있습니다(봉인뿐이었다면 지금 풀었습니다). 재초기화하지 않습니다."; return 1 ;;
    "True True")
      if [ -z "$key" ]; then
        echo "계속: openbao-init에 키가 없습니다. 오프라인 사본도 없는지 확인합니다."
      elif [ "$rc" = 0 ]; then
        echo "중단: 키는 받아들여졌는데 아직 봉인입니다. openbao-0이 방금 다시 시작했을 수 있으니 잠시 뒤 gate를 다시 실행합니다."
        echo "  그래도 같으면 키 조각이 더 필요한 구성입니다. 나머지 조각으로 unseal합니다."; return 1
      elif grep -qE "$BAD_KEY|valid hex or base64" <<< "$err"; then
        echo "계속: openbao-init의 키로 열 수 없습니다(틀렸거나 형식이 깨짐). 오프라인 사본에도 없어야 합니다."
      else
        echo "중단: unseal이 키가 아닌 이유로 실패했습니다: $err"; return 1
      fi ;;
    "False True") echo "계속: OpenBao가 비어 있습니다." ;;
    "")
      if sudo test -d "${DIR%/*}" && sudo test ! -e "$DIR/vault.db"; then
        echo "계속: 데이터 $DIR 가 없습니다."
      elif [ "$corrupt" = yes ] && [ -z "$first" ]; then
        VIA_CORRUPT=yes; echo "계속: 손상으로 확인한 데이터를 옆으로 옮깁니다."
      else
        echo "중단: 데이터는 있는데 상태를 읽지 못합니다. 'kubectl logs openbao-0 -n storage --tail=50'을 봅니다."
        echo "  파드·네트워크 문제면 먼저 고칩니다. 로그로 손상이 확실할 때만(예: failed to open bolt file) gate --data-is-corrupt, stop --data-is-corrupt를 실행합니다."
        return 1
      fi ;;
    *) echo "중단: 알 수 없는 상태: $state"; return 1 ;;
  esac
}

cmd_gate() {
  [ "$DRY" = yes ] || rm -f "$GATE_RECORD"
  [ -z "$PHASE" ] || refuse "이미 진행 중입니다."
  gate_check "$CORRUPT" || exit 1
  plan "gate 통과. 실제 실행은 통과 기록 $GATE_RECORD 를 남김(30분 유효)"
  ( umask 077; date +%s > "$GATE_RECORD" )
  echo "DIR=$DIR"
  if [ "$VIA_CORRUPT" = yes ]; then echo "다음(30분 안에): stop --data-is-corrupt"; else echo "다음(30분 안에): stop"; fi
}

# D-REINIT-SPACE: a full disk after the stop leaves OpenBao and Argo CD down, because not even `undo` can record its
# phase. So the space is checked before anything is stopped. It refuses only below MIN_FREE_KB (a margin, not a
# measured need) for the work directory, and for the NFS directory that plus one copy of the snapshots. The size of
# the current data only warns: it is moved, not copied, only a restore writes a second store, and a damaged one may
# not be readable.
free_kb() { sudo df -Pk "$1" | awk 'NR==2 {print $4}'; }
check_space() {
  local snap=${DIR%/*}/openbao-snapshots copy=0 need work nfs store
  if sudo test -d "$snap"; then
    copy=$(sudo du -sk "$snap" | cut -f1) || die "$snap 의 크기를 확인하지 못했습니다. 아무것도 멈추지 않았습니다."
  fi
  need=$((MIN_FREE_KB + copy))
  work=$(free_kb "$(dirname "$W")") && nfs=$(free_kb "${DIR%/*}") && [[ "$work" =~ ^[0-9]+$ && "$nfs" =~ ^[0-9]+$ ]] ||
    die "남은 공간을 확인하지 못했습니다. 아무것도 멈추지 않았습니다."
  [ "$work" -ge "$MIN_FREE_KB" ] && [ "$nfs" -ge "$need" ] ||
    die "공간이 부족합니다(작업 폴더 ${work} KB / 필요 ${MIN_FREE_KB} KB, NFS ${nfs} KB / 필요 ${need} KB = 여유분 ${MIN_FREE_KB} + 스냅샷 사본 ${copy}). 비운 뒤 gate부터 다시. 아무것도 멈추지 않았습니다."
  sudo test -d "$DIR" || return 0
  if store=$(sudo du -sk "$DIR" 2>/dev/null | cut -f1) && [[ "$store" =~ ^[0-9]+$ ]]; then
    [ "$nfs" -ge $((need + store)) ] ||
      echo "주의: 스냅샷을 복원하면 NFS에 약 ${store} KB가 더 필요할 수 있습니다(남은 ${nfs} KB, 지금 필요 ${need} KB). 계속합니다."
  else
    echo "주의: $DIR 의 크기를 읽지 못했습니다. 스냅샷을 복원하면 그만큼의 공간이 더 필요할 수 있습니다. 계속합니다."
  fi
}

cmd_stop() {
  [ -z "$PHASE" ] || refuse "gate를 통과한 상태가 아닙니다."
  [ -f "$GATE_RECORD" ] || refuse "gate 통과 기록이 없습니다."
  if ! record_valid; then
    [ "$DRY" = yes ] || rm -f "$GATE_RECORD"
    refuse "gate 통과 기록이 만료됐거나(30분) 비어 있거나 손상됐습니다."
  fi
  plan "gate 검사를 다시 실행(통과해야 계속)" "작업 폴더와 NFS의 남은 공간 확인" "mkdir -m 700 $W" \
    "kubectl scale statefulset argocd-application-controller -n devtools --replicas=0  # 모든 Argo CD 동기화가 멈춤" \
    "kubectl patch cronjob openbao-auto-unseal -n storage  # suspend" \
    "kubectl patch cronjob openbao-snapshot -n storage  # suspend (있을 때)" \
    "kubectl scale statefulset openbao -n storage --replicas=0"
  gate_check "$CORRUPT" || { rm -f "$GATE_RECORD"; exit 1; }
  check_space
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
  echo "옮기기 전에: nfs-quota-agent의 자동 정리(cleanup-dry-run=false)나 웹 UI의 고아 삭제를 켰다면 끄고, 끝날 때까지 켜지 마세요."
  if have=$(kubectl get secret openbao-init -n storage --ignore-not-found -o name) &&
    { [ -z "$have" ] || copy_secret openbao-init "openbao-init-old-$TS"; } &&
    copy_snapshots &&
    { sudo test -d "$DIR.old-$TS" ||
      { { sudo test -d "$DIR" || sudo install -d "$DIR"; } && sudo mv "$DIR" "$DIR.old-$TS"; }; } &&
    sudo install -d -o nobody -g nogroup -m 777 "$DIR" && set_phase init; then
    echo "계속: init. 옛 데이터: $DIR.old-$TS"
  else
    echo "중단: 원인을 고쳐 set-aside를 다시 실행하거나 undo를 실행합니다."; exit 1
  fi
}

cmd_init() {
  local rc=0
  [ "$PHASE" != init ] || [ ! -s "$W/init.json" ] || refuse "init.json이 있으면 덮어쓰지 않습니다."
  need_phase init
  plan "kubectl scale statefulset openbao -n storage --replicas=1" \
    "kubectl exec openbao-0 -n storage -- bao operator init (결과는 $W/init.json, 600)"
  if ! { kubectl scale statefulset openbao -n storage --replicas=1 && wait_bao && [ "$(bao_state)" = "False True" ]; }; then
    echo "중단: 빈 OpenBao가 아닙니다($(bao_state)). undo를 실행합니다."; exit 1
  fi
  set_phase save || exit 1
  # D-REINIT-INIT: the only copy of the new keys is this output. HUP and INT are ignored (bash and kubectl keep
  # them ignored), so a dropped session or Ctrl-C does not stop it. TERM still ends kubectl. No trap removes the
  # file: it goes only here, after kubectl has ended, when it is empty. The bao client gives up after 60 s.
  echo "init을 실행합니다. 보통 60초(bao 클라이언트 제한) 안에 끝나며 그동안 Ctrl-C는 효과가 없습니다. 더 걸리면 다른 셸에서 kubectl 프로세스를 종료(TERM)합니다."
  ( trap '' HUP INT TERM; umask 077; kubectl exec openbao-0 -n storage -- env BAO_CLIENT_TIMEOUT=60s \
      bao operator init -tls-skip-verify -key-shares=1 -key-threshold=1 -format=json > "$W/init.json" ) || rc=$?
  [ -s "$W/init.json" ] || rm -f "$W/init.json"
  if [ "$rc" != 0 ] || [ ! -s "$W/init.json" ]; then
    echo "중단: bao operator init이 실패했거나 출력이 없습니다. save를 실행해 상태를 확인합니다."; exit 1
  fi
  echo "계속: save."
}

cmd_save() {
  need_phase save
  if [ ! -s "$W/init.json" ]; then
    if [ "$(bao_state)" = "False True" ]; then
      plan "PHASE를 init으로 되돌림"
      set_phase init && echo "중단: init이 되지 않았습니다. init을 다시 실행합니다."
    elif [[ "$(bao_state)" == "True "* ]]; then echo "중단: 초기화됐는데 키 출력이 없습니다. undo를 실행합니다."
    else echo "중단: 키 출력이 없고 OpenBao 상태를 읽지 못해 init이 됐는지 알 수 없습니다. openbao-0을 확인한 뒤 save를 다시 실행합니다(급하면 undo: 옛 데이터는 그대로)."; fi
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
  [[ "$PWD/x.snap" =~ $DIR_FORM ]] || refuse "이 디렉터리 경로는 기록할 수 없습니다. 다른 디렉터리에서 실행합니다."
  [ ! -L x.snap ] || refuse "x.snap이 symlink입니다. 평문 파일 자체를 x.snap으로 두고 실행합니다."
  case "$(pwd -P)/" in "$(cd "$W" && pwd -P)"/*) refuse "작업 폴더 안에서는 실행하지 않습니다. 다른 디렉터리에 x.snap을 두고 실행합니다." ;; esac
  # one path is recorded: a first copy elsewhere must not be forgotten
  { [ -z "$SNAPFILE" ] || { [ ! -e "$SNAPFILE" ] && [ ! -L "$SNAPFILE" ]; } || [ "$SNAPFILE" -ef x.snap ]; } ||
    refuse "먼저 쓴 평문 스냅샷이 다른 곳에 남아 있습니다: $SNAPFILE. 지우거나 그 디렉터리에서 restore를 실행합니다."
  plan "kubectl cp x.snap storage/openbao-0:/tmp/restore.snap" \
    "kubectl exec -i -n storage openbao-0 -- bao operator raft snapshot restore -force (토큰은 stdin)"
  if [ -s "$W/token" ] && [ "$(bao_state)" = "True False" ] &&
    kubectl get secret "openbao-init-old-$TS" -n storage -o name >/dev/null &&
    SNAPFILE=$PWD/x.snap && set_phase 'done' &&   # recorded before anything else, so no interruption forgets the file
    kubectl cp x.snap storage/openbao-0:/tmp/restore.snap && set_phase restoring; then
    if kubectl exec -i -n storage openbao-0 -- sh -c 'read -r BAO_TOKEN; export BAO_TOKEN
      bao operator raft snapshot restore -tls-skip-verify -force /tmp/restore.snap' < "$W/token"; then
      echo "restore 명령은 성공했습니다."
    else
      echo "restore 명령이 실패했습니다."
    fi
    echo "계속: 성공이든 실패든 finish-restore를 실행합니다."
  else
    echo "중단: 복원을 시작하지 않았습니다(token 파일, OpenBao 상태, openbao-init-old-$TS 를 확인. Secret이 없으면 old-key)."; exit 1
  fi
}

secret_data() { kubectl get secret "$1" -n storage -o jsonpath='{.data}'; }
# D-REINIT-OLDKEY: openbao-init-old-<TS> can be the only copy of the old key, so nothing replaces it before it has
# been copied to a new name, and only input of the right form is written. Only after `set-aside`, which writes the
# same Secret from openbao-init.
cmd_old_key() {
  local key='' token='' name aside='' have n=1
  need_phase init save 'done' restoring
  name=openbao-init-old-$TS
  plan "unseal 키와 root 토큰을 묻고(또는 stdin 두 줄) 형식을 확인" \
    "$name 이 있으면 $name-prev<N> 으로 복사" "kubectl create/replace Secret $name (Velero 제외 label)"
  IFS=$' \t\r\n' read -rsp 'unseal key (화면에 보이지 않음): ' key || true
  [ ! -t 0 ] || echo
  [[ "$key" =~ $KEY_FORM ]] || {
    [[ "$key" != \[* ]] || echo 'init.json의 ["..."] 형태라면 괄호와 따옴표를 빼고 값만 넣습니다.'
    echo "중단: unseal 키의 형식이 아닙니다(base64 44자 또는 hex 64/66자). 아무것도 바꾸지 않았습니다."; exit 1
  }
  local read_line=yes
  IFS=$' \t\r\n' read -rsp 'root token (화면에 보이지 않음): ' token || read_line=no
  [ ! -t 0 ] || echo
  if [ -z "$token" ]; then
    # an empty token is deliberate only when its line arrived; a cut-off pipe ends before it
    [ "$read_line" = yes ] || { echo "중단: 입력이 키 뒤에서 끝났습니다. 토큰이 없으면 빈 줄을 넣습니다. 아무것도 바꾸지 않았습니다."; exit 1; }
    echo "경고: root 토큰 없이 저장합니다. 복원과 unseal은 키로 되지만, 그 뒤 토큰이 필요하면 새 root 토큰을 만들어야 합니다(문서 12절)."
  else
    [[ "$token" =~ $TOKEN_FORM ]] || { echo "중단: root 토큰의 형식이 아닙니다(s. 로 시작). 아무것도 바꾸지 않았습니다."; exit 1; }
  fi
  have=$(kubectl get secret "$name" -n storage --ignore-not-found -o name) || die "$name 을 조회하지 못했습니다. 아무것도 바꾸지 않았습니다."
  if [ -n "$have" ]; then
    while :; do
      aside=$name-prev$n
      n=$((n + 1))
      have=$(kubectl get secret "$aside" -n storage --ignore-not-found -o name) || die "$aside 를 조회하지 못했습니다. 아무것도 바꾸지 않았습니다."
      [ -n "$have" ] || break
    done
    copy_secret "$name" "$aside" && [ "$(secret_data "$name")" = "$(secret_data "$aside")" ] ||
      die "기존 $name 을 $aside 로 남기지 못했습니다. $name 은 바꾸지 않았습니다."
    echo "기존 값은 $aside 에 남겼습니다."
  fi
  if [ -z "$KEPT" ]; then   # only the first run: a later copy holds typed values
    KEPT=${aside:-none}
    set_phase "$PHASE" || exit 1
  fi
  if printf '%s\n%s\n' "$key" "$token" |
    python3 -c 'import base64,json,sys; k,t=sys.stdin.read().split("\n")[:2]; e=lambda v: base64.b64encode(v.encode()).decode(); print(json.dumps({"apiVersion":"v1","kind":"Secret","type":"Opaque","metadata":{"name":sys.argv[1],"namespace":"storage","labels":{"velero.io/exclude-from-backup":"true"}},"data":{"unseal_keys_b64":e(k),"root_token":e(t)}}))' "$name" |
    if [ -n "$aside" ]; then kubectl replace -f -; else kubectl create -f -; fi &&
    kubectl get secret "$name" -n storage -o jsonpath='{.data.unseal_keys_b64}' | base64 -d | cmp -s - <(printf %s "$key") &&
    kubectl get secret "$name" -n storage -o jsonpath='{.data.root_token}' | base64 -d | cmp -s - <(printf %s "$token"); then
    echo "$name 을 저장했습니다."
  else
    die "$name 을 저장하지 않았거나 확인하지 못했습니다. old-key를 다시 실행합니다."
  fi
  # Only a sealed OpenBao after a restore can hold the old data; elsewhere it cannot say anything about this key.
  if [ "$PHASE" = restoring ] && [ "$(bao_state)" = "True True" ]; then
    bao_unseal_stdin < <(printf %s "$key") >/dev/null || true
    if [ "$(bao_state)" = "True False" ]; then
      echo "확인: OpenBao가 이 unseal 키로 열렸습니다."
      if [ -n "$token" ] && bao_lookup < <(printf %s "$token"); then echo "확인: root 토큰도 동작합니다."; else echo "root 토큰은 확인되지 않았습니다(폐기됐거나 틀림)."; fi
    else
      echo "확인되지 않음: 지금 OpenBao는 이 키로 열리지 않습니다(복원이 안 됐거나 키가 틀림)."
    fi
  else
    echo "확인되지 않음: 지금 OpenBao로는 옛 키와 토큰을 확인할 수 없습니다. 맞는지는 finish-restore나 undo 뒤 unseal에서 드러납니다."
  fi
  echo "다음: $(next_step)"
}

snapshot_note() {   # the plaintext snapshot `restore` read, while it is still there
  [ -z "$SNAPFILE" ] || { [ ! -e "$SNAPFILE" ] && [ ! -L "$SNAPFILE" ]; } ||
    echo "주의: 평문 스냅샷이 남아 있습니다: $SNAPFILE ($1)"
}
# D-REINIT-SNAPFILE: the record is dropped only after the file is gone, so a later file at that path is never
# removed. A kill in between leaves the record; the next command then finds no file and drops it.
forget_gone_snapshot() {
  local dir=${SNAPFILE%/*}
  [ -n "$SNAPFILE" ] && [ ! -e "$SNAPFILE" ] && [ ! -L "$SNAPFILE" ] && { [ ! -e "$dir" ] || [ -x "$dir" ]; } || return 0
  echo "기록한 평문 스냅샷이 그 경로에 없습니다: $SNAPFILE (마운트되지 않은 파일 시스템에 있다면 직접 지웁니다). 기록을 지웁니다."
  drop_snapshot_record
}
# a record left behind is harmless, so failing to write the state must not stop the command
drop_snapshot_record() {
  SNAPFILE=''
  set_phase "$PHASE" >/dev/null || echo "주의: 평문 스냅샷 기록을 지우지 못했습니다(디스크 공간·권한 확인). 계속합니다."
}
remove_snapshot() {   # 1 = a plaintext file may still be there
  [ -n "$SNAPFILE" ] || return 0
  if [ -L "$SNAPFILE" ]; then
    echo "중단: $SNAPFILE 은 symlink라 가리키는 평문 파일을 지우지 않았습니다. 그 파일과 링크를 직접 지웁니다."
    return 1
  fi
  if [ -e "$SNAPFILE" ]; then
    rm -f "$SNAPFILE" || { echo "중단: 평문 스냅샷 $SNAPFILE 을 지우지 못했습니다. 직접 지웁니다."; return 1; }
    echo "평문 스냅샷을 지웠습니다: $SNAPFILE"
    drop_snapshot_record
  else
    forget_gone_snapshot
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
        if copy_secret "openbao-init-old-$TS" openbao-init && set_phase restored; then
          rc=0
          [ -n "$SNAPFILE" ] || rm -f x.snap   # a restore started before the path was recorded
          echo "계속: restored. openbao-init은 $([ -z "$KEPT" ] && echo 원본 || echo "old-key로 입력한 값")입니다. 복원 직후에는 configure가 필요 없습니다(설정은 스냅샷에 있음). 다음: verify."
        else
          echo "중단: 복원 마무리를 끝내지 못했습니다. 원인을 고치고 finish-restore를 다시 실행합니다."
        fi
        [ "$PHASE" != restored ] || remove_snapshot || rc=1
        for _ in {1..6}; do
          kubectl get secret openbao-init -n storage -o jsonpath='{.data.root_token}' | base64 -d | bao_lookup && { token=ok; break; }
          sleep 5
        done
        [ "$token" = ok ] || echo "경고: 원본 root 토큰이 동작하지 않습니다. 데이터와 자동 unseal은 정상이고 토큰은 configure에만 필요합니다(복원 직후에는 필요 없음).
  토큰이 필요하면 SSO로 cluster-admin 로그인한 토큰과 unseal 키로 generate-root를 해서 새 root 토큰을 만듭니다(문서 12절 '새 root 토큰').
  SSO를 쓸 수 없으면: unseal 키만으로 하는 generate-root는 기본 설정에서 거부됩니다(listener disable_unauthed_generate_root_endpoints=false 필요)." ;;
      new) if set_phase 'done'; then
          echo "중단: 복원되지 않았습니다. openbao-init은 새 값 그대로입니다. 원인을 고쳐 restore를 다시 실행합니다."
        fi ;;
      neither) echo "중단: 원본 키와 새 키로 모두 열리지 않습니다. 원본 키를 old-key로 손으로 넣었다면 먼저 확인해 old-key, finish-restore를 다시 실행합니다."
        echo "  원본 키가 맞다면 잘못된 스냅샷입니다: undo --discard-new-data, 그 뒤 gate." ;;
      *) echo "중단: 키를 확인하지 못했습니다($err $err2). finish-restore를 다시 실행합니다." ;;
    esac
    key=''
  else
    echo "중단: 파드 또는 openbao-init-old-$TS 를 읽지 못했습니다. finish-restore를 다시 실행합니다."
  fi
  resume_bao || rc=1
  [ "$PHASE" != restored ] || snapshot_note "필요 없으면 지웁니다. cleanup도 지웁니다"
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
  if kubectl get secret openbao-init -n storage -o jsonpath='{.data.root_token}' | base64 -d | bao_lookup; then
    echo "root 토큰 OK"
  elif [ "$PHASE" = restored ]; then
    # D-REINIT-REVOKED: a snapshot can hold a revoked root token; verify cannot make it work.
    echo "경고: 스냅샷의 root 토큰이 동작하지 않습니다(폐기된 토큰). SSO로 cluster-admin 로그인해 새 토큰을 만듭니다(문서 12절 '새 root 토큰')."
  else
    echo "root 토큰 확인 실패"; rc=1
  fi
  resume_snapshot || rc=1
  snapshot_note "cleanup이 지웁니다"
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
  local extra
  need_phase 'done' restored
  extra=$(find "$W" -mindepth 1 ! -name init.json ! -name key ! -name token ! -name state ! -name state.new) ||
    refuse "$W 를 읽지 못했습니다."
  [ -z "$extra" ] || refuse "이 스크립트가 만들지 않은 파일이 있습니다. 옮긴 뒤 cleanup을 실행합니다: $extra"
  if [ "$(kubectl get cronjob openbao-auto-unseal -n storage -o jsonpath='{.spec.suspend}')" = false ] &&
    [ "$(kubectl get cronjob openbao-snapshot -n storage --ignore-not-found -o jsonpath='{.spec.suspend}')" = "$SNAPWAS" ] &&
    [ "$(kubectl get statefulset argocd-application-controller -n devtools -o jsonpath='{.status.readyReplicas}')" = 1 ]; then
    plan "rm -f $W/{init.json,key,token,state}; rmdir $W" ${SNAPFILE:+"rm -f $SNAPFILE (남아 있으면)"}
    remove_snapshot || exit 1
    rm -f "$W/init.json" "$W/key" "$W/token" "$W/state" "$W/state.new" && rmdir "$W"
    echo "평문 키 파일을 지웠습니다. .old-* 디렉터리와 openbao-init-old-*는 옛 키를 못 찾는다고 정한 뒤 지웁니다."
  else
    refuse "자동 unseal, 스냅샷 CronJob, Argo CD controller가 돌아오지 않았습니다. verify부터 다시 봅니다."
  fi
}

cmd_undo() {
  local old='' have='' from old_there
  [ "$DRY" = yes ] || rm -f "$GATE_RECORD"
  if [ -z "$PHASE" ]; then
    plan "옮긴 것이 없어 재개만 함: openbao와 argocd-application-controller를 1로, openbao-auto-unseal 재개"
    echo "작업 폴더가 없어 옮긴 것이 없습니다. 재개만 합니다."
    resume_bao || exit 1
    return 0
  fi
  from=$PHASE
  [ "$from" != undoing ] || from=$UNDOFROM
  case "$from" in
    done|restoring|restored)
      [ "$DISCARD" = yes ] || refuse "새 OpenBao에 쓴 값을 버리려면 undo --discard-new-data를 실행합니다." ;;
  esac
  # D-REINIT-UNDOCHECK: without the NFS directory, "no .old" would read as "nothing was moved".
  sudo test -d "${DIR%/*}" || refuse "${DIR%/*} 를 읽지 못합니다. NFS 디스크 마운트와 sudo를 확인합니다. 아무것도 바꾸지 않았습니다."
  # Decided once: "absent" needs its own positive answer, so a failing sudo refuses instead of skipping the move.
  if sudo test -d "$DIR.old-$TS"; then old_there=yes
  elif sudo test ! -e "$DIR.old-$TS"; then old_there=no
  else refuse "$DIR.old-$TS 를 확인하지 못했습니다(sudo). 아무것도 바꾸지 않았습니다."; fi
  # After `set-aside` the old data is in .old-<TS>, and from `save` on DIR is the NEW store. DIR counts alone only
  # when an earlier `undo` may already have moved the old data back.
  case "$from" in
    init|save|done|restoring|restored)
      [ "$old_there" = yes ] || { [ "$PHASE" = undoing ] && sudo test -d "$DIR"; } ||
        refuse "옛 데이터 $DIR.old-$TS 가 없습니다. 아무것도 바꾸지 않았습니다." ;;
  esac
  plan "kubectl scale statefulset argocd-application-controller -n devtools --replicas=0" \
    "kubectl scale statefulset openbao -n storage --replicas=0" \
    "sudo mv $DIR $DIR.failed-$TS; sudo mv $DIR.old-$TS $DIR (옮긴 데이터가 있을 때)" \
    "kubectl create/replace Secret openbao-init (openbao-init-old-$TS가 있을 때)" \
    "kubectl scale statefulset openbao -n storage --replicas=1" \
    "kubectl scale statefulset argocd-application-controller -n devtools --replicas=1" \
    "kubectl patch cronjob openbao-auto-unseal -n storage  # resume" \
    "kubectl patch cronjob openbao-snapshot -n storage  # stop 전 상태로" "mv $W $W.aborted-$TS"
  UNDOFROM=$from
  set_phase undoing || exit 1   # from here only `undo` runs
  if kubectl scale statefulset argocd-application-controller -n devtools --replicas=0 &&
    kubectl wait --for=delete pod/argocd-application-controller-0 -n devtools --timeout=120s &&
    kubectl scale statefulset openbao -n storage --replicas=0 &&
    kubectl wait --for=delete pod/openbao-0 -n storage --timeout=180s &&
    { [ "$old_there" = no ] ||
      { { ! sudo test -d "$DIR" || sudo mv "$DIR" "$DIR.failed-$TS"; } && sudo mv "$DIR.old-$TS" "$DIR"; }; } &&
    old=$(kubectl get secret "openbao-init-old-$TS" -n storage --ignore-not-found -o name) &&
    { [ -z "$old" ] || copy_secret "openbao-init-old-$TS" openbao-init; } &&
    have=$(kubectl get secret openbao-init -n storage --ignore-not-found -o name) &&
    resume_bao && resume_snapshot && mv "$W" "$W.aborted-$TS"; then
    echo "되돌렸습니다. 버린 새 데이터: $DIR.failed-$TS, 그 키: $W.aborted-$TS/init.json (있는 경우)"
    # set-aside copies openbao-init before it records `init`, so from there on no copy means there was no Secret.
    if [ -n "$KEPT" ] && [ -n "$old" ]; then
      echo "openbao-init에는 old-key로 입력한 값이 있습니다(재초기화 전의 openbao-init이 아닐 수 있음)."
      if [ "$KEPT" = none ]; then echo "old-key 전에는 openbao-init-old-$TS 가 없었습니다. 옛 데이터는 맞는 키로 unseal합니다."
      else echo "old-key 전에 있던 값은 Secret $KEPT 에 있습니다. 옛 데이터는 맞는 키로 unseal합니다."; fi
    elif [ -z "$have" ]; then
      echo "openbao-init이 없습니다. 옛 데이터는 맞는 키(오프라인 사본)로 unseal합니다."
    elif [ -n "$old" ]; then
      echo "OpenBao가 봉인된 채면 옛 데이터의 맞는 키로 unseal합니다. openbao-init에는 재초기화 전 값이 있습니다."
    elif [ "$from" = stopping ] || [ "$from" = stopped ]; then
      echo "OpenBao가 봉인된 채면 옛 데이터의 맞는 키로 unseal합니다. openbao-init은 바꾸지 않았습니다."
    else
      echo "openbao-init에 있는 값은 버린 새 데이터의 것이라 옛 데이터를 열지 못합니다(재초기화 전에는 이 Secret이 없었음). 맞는 키로 unseal합니다."
    fi
    snapshot_note "필요 없으면 지웁니다"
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
  snapshot_note "restore에 필요 없으면 지웁니다. cleanup도 지웁니다"
  # while another command holds the lock its files are half written: any next step read from them may be wrong
  if command -v flock >/dev/null && exec 9< "$(dirname "$W")" && ! flock -n 9; then
    echo "다른 명령이 실행 중입니다. 끝난 뒤 status를 다시 실행합니다."
  else
    exec 9<&-
    echo "다음: $(next_step)"
  fi
}

tmp_cleanup() { rm -f "$W/state.new" 2>/dev/null || true; }   # a half-written state file; never a key file

die() { echo "중단: $*"; exit 1; }
recently_written() {   # modified less than GATE_TTL seconds ago; a time in the future (clock set back) is not recent
  local at age
  at=$(stat -L -c %Y "$1" 2>/dev/null || stat -L -f %m "$1") || return 0
  age=$(($(date +%s) - at))
  [ "$age" -ge 0 ] && [ "$age" -lt "$GATE_TTL" ]
}
# D-REINIT-USER: the hazard is a second user who does not see, or cannot continue, a running procedure.
preflight() {
  local parent path
  parent=$(dirname "$W")
  [ -d "$parent" ] && [ -x "$parent" ] || die "$parent 에 들어갈 수 없습니다. Vagrant는 vagrant 사용자, Kakao는 sudo -i로 실행합니다."
  for path in "$W" "$GATE_RECORD"; do
    # another user's EXPIRED gate record stands for nothing: `gate` replaces it
    [ ! -e "$path" ] || [ -O "$path" ] ||
      { [ "$path" = "$GATE_RECORD" ] && ! recently_written "$path"; } ||
      die "$path 는 사용자 $(find "$path" -maxdepth 0 -printf '%u' 2>/dev/null || stat -f %Su "$path")의 것입니다. 그 사용자로 실행합니다."
  done
  if [ -z "${KUBECONFIG:-}" ]; then
    [ -r "$NODE_KUBECONFIG" ] ||
      die "$NODE_KUBECONFIG 를 읽을 수 없습니다. Vagrant는 vagrant 사용자, Kakao는 sudo -i로 실행합니다(또는 KUBECONFIG를 지정)."
    export KUBECONFIG=$NODE_KUBECONFIG
  fi
  echo "workdir=$W KUBECONFIG=$KUBECONFIG"
}
# D-REINIT-LOCK: one command at a time. The lock is on the parent directory, so it leaves no file and does not
# depend on who created it. Children keep it, so a killed script stays locked while its kubectl still runs.
take_lock() {
  command -v flock >/dev/null || die "flock이 없습니다(util-linux)."
  exec 9< "$(dirname "$W")"
  flock -n 9 || die "다른 openbao-reinit이 실행 중입니다(끊긴 셸의 kubectl이 남았을 수 있음). 끝난 뒤 다시 실행합니다.
  잡고 있는 프로세스: sudo fuser -v $(dirname "$W")  (ACCESS 열에 f가 있는 bash, kubectl)"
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
      gate|stop|set-aside|init|save|old-key|restore|finish-restore|configure|verify|cleanup|undo|status)
        [ -z "$cmd" ] || { usage >&2; exit 2; }
        cmd=$1 ;;
      *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
  done
  [ -n "$cmd" ] || { usage >&2; exit 2; }
  [ "$CORRUPT" = no ] || [ "$cmd" = gate ] || [ "$cmd" = stop ] || { echo "--data-is-corrupt is for gate and stop only" >&2; exit 2; }
  [ "$DISCARD" = no ] || [ "$cmd" = undo ] || { echo "--discard-new-data is for undo only" >&2; exit 2; }
  version_line
  preflight
  [ "$cmd" = status ] || take_lock
  read_state || { report_damaged; exit 1; }
  [ "$DRY" = yes ] || [ "$cmd" = status ] || trap tmp_cleanup EXIT
  [ "$DRY" = yes ] || [ "$cmd" = status ] || forget_gone_snapshot
  "cmd_${cmd//-/_}"
}

main "$@"
