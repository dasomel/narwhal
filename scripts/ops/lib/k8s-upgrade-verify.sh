#!/usr/bin/env bash
# Verification and rollback phase runners for scripts/ops/upgrade-k8s.sh (macOS /bin/bash 3.2 compatible).
# Sourced by upgrade-k8s.sh alongside scripts/ops/lib/k8s-upgrade-lib.sh.

snapshot_kube_bench_baseline() {
  local kb_dir="$STATE_DIR/kb-baseline-${CLUSTER_STATE_KEY}"
  mkdir -p "$kb_dir" && chmod 700 "$kb_dir"
  local cjs_json cj_names cj
  if ! cjs_json=$(kube -n security-system get cronjobs -o json 2>/dev/null); then
    return 0
  fi
  cj_names=$(python3 -c 'import json,sys; print("\n".join(sorted(i["metadata"]["name"] for i in json.loads(sys.stdin.read()).get("items",[]) if (i.get("metadata",{}).get("name","")).startswith("cis-bench-"))))' <<< "$cjs_json" 2>/dev/null || true)
  while IFS= read -r cj; do
    [[ -n "$cj" ]] || continue
    kube -n security-system get cm "${cj}-latest" -o jsonpath='{.data.record\.json}' > "$kb_dir/${cj}-latest.json" 2>/dev/null || rm -f "$kb_dir/${cj}-latest.json"
  done <<< "$cj_names"
}

run_kube_bench_verify() {
  # D-K8SUP-KUBE-BENCH: run cis-bench-* CronJobs and compare against pre-upgrade baseline.
  local expected_ver="$1"
  if ((WITH_KUBE_BENCH == 0)); then
    add_gate post_kube_bench SKIP "--with-kube-bench not requested"
    return 0
  fi
  if [[ ! -r "$CIS_RECORDER_SCRIPT" ]]; then
    add_gate post_kube_bench SKIP "cis-benchmark-recorder.sh not found at ${CIS_RECORDER_SCRIPT}"
    return 0
  fi
  if ! kube -n security-system get cronjobs -o json > "$WORK/cis-cjs.json" 2>"$WORK/cis-cjs.err"; then
    add_gate post_kube_bench FAIL "cannot list security-system CronJobs: $(cat "$WORK/cis-cjs.err" 2>/dev/null || true)"
    return 1
  fi
  local cj_names cj kb_errs="" kb_notes=()
  cj_names=$(python3 -c 'import json,sys; print("\n".join(sorted(i["metadata"]["name"] for i in json.loads(sys.stdin.read()).get("items",[]) if (i.get("metadata",{}).get("name","")).startswith("cis-bench-"))))' < "$WORK/cis-cjs.json" 2>/dev/null || true)
  if [[ -z "$cj_names" ]]; then
    add_gate post_kube_bench SKIP "no cis-bench-* CronJobs deployed in security-system"
    return 0
  fi
  [[ -n "$CLUSTER_STATE_KEY" ]] || cluster_state_key
  local kb_dir="$STATE_DIR/kb-baseline-${CLUSTER_STATE_KEY}"
  local stamp job_name before_file after_file
  stamp=$(date -u +%Y%m%d%H%M%S)
  while IFS= read -r cj; do
    [[ -n "$cj" ]] || continue
    before_file=""
    if [[ -s "$kb_dir/${cj}-latest.json" ]]; then
      before_file="$kb_dir/${cj}-latest.json"
    elif kube -n security-system get cm "${cj}-latest" -o jsonpath='{.data.record\.json}' > "$WORK/kb-before-${cj}.json" 2>/dev/null && [[ -s "$WORK/kb-before-${cj}.json" ]]; then
      before_file="$WORK/kb-before-${cj}.json"
    fi
    job_name="${cj}-upg-${stamp}-$$"
    if ! kube -n security-system create job --from="cronjob/${cj}" "$job_name" >/dev/null 2>"$WORK/kb-job.err"; then
      kb_errs="${kb_errs:+${kb_errs}; }${cj}: cannot create Job ($(cat "$WORK/kb-job.err" 2>/dev/null || true))"
      continue
    fi
    kube -n security-system patch "job/${job_name}" --type merge -p '{"spec":{"ttlSecondsAfterFinished":300}}' >/dev/null 2>&1 || true
    if ! kube_long -n security-system wait --for=condition=complete "job/${job_name}" --timeout="${TIMEOUT}s" >/dev/null 2>"$WORK/kb-wait.err"; then
      kube -n security-system delete "job/${job_name}" --ignore-not-found --cascade=background >/dev/null 2>&1 || true
      kb_errs="${kb_errs:+${kb_errs}; }${cj}: Job ${job_name} did not complete ($(cat "$WORK/kb-wait.err" 2>/dev/null || true))"
      continue
    fi
    after_file="$WORK/kb-after-${cj}.json"
    if ! kube -n security-system get cm "${cj}-latest" -o jsonpath='{.data.record\.json}' > "$after_file" 2>/dev/null || [[ ! -s "$after_file" ]]; then
      kb_errs="${kb_errs:+${kb_errs}; }${cj}: missing record.json in ConfigMap ${cj}-latest"
      continue
    fi
    if run_helper kube-bench-compare "$before_file" "$after_file" "$expected_ver"; then
      if [[ "$GATE_RES" == "PASS" ]]; then
        kb_notes+=("$GATE_REASON")
      else
        kb_errs="${kb_errs:+${kb_errs}; }${GATE_REASON}"
      fi
    else
      kb_errs="${kb_errs:+${kb_errs}; }${GATE_REASON}"
    fi
  done <<< "$cj_names"
  if [[ -n "$kb_errs" ]]; then
    add_gate post_kube_bench FAIL "$kb_errs"
    return 1
  fi
  add_gate post_kube_bench PASS "${kb_notes[*]}"
  return 0
}

run_verify_gates() {
  local fail_count=0 expected_ver="$TARGET" cp_name cp_map
  load_cluster_basics || return 1
  [[ -n "$expected_ver" ]] || expected_ver="$CURRENT_VERSION"
  local cli_csv="" m
  for m in "${NODES[@]}"; do cli_csv="${cli_csv:+${cli_csv},}${m%%=*}"; done
  if ! run_helper kubelet-skew "$WORK/nodes.json" "$CURRENT_VERSION" "$expected_ver" "$cli_csv"; then
    :
  fi
  if [[ -n "$GATE_OUT" ]]; then
    CONTROL_PLANE_COUNT=$(printf '%s' "$GATE_OUT" | json_field controlPlaneCount 2>/dev/null || echo 0)
    CP_NODES=(); while IFS= read -r n; do [[ -n "$n" ]] && CP_NODES+=("$n"); done <<< "$(printf '%s' "$GATE_OUT" | json_field controlPlanes 2>/dev/null || true)"
  fi
  add_gate post_kubelet_skew "$GATE_RES" "$GATE_REASON"
  [[ "$GATE_RES" == "PASS" || "$GATE_RES" == "SKIP" ]] || fail_count=$((fail_count + 1))

  # 0. Cluster serverVersion == target
  if [[ -n "$CURRENT_VERSION" && "$CURRENT_VERSION" == "$expected_ver" ]]; then
    add_gate post_server_version PASS "cluster serverVersion is ${CURRENT_VERSION} (expected ${expected_ver})"
  else
    add_gate post_server_version FAIL "cluster serverVersion is ${CURRENT_VERSION:-<empty>}, expected ${expected_ver}"
    fail_count=$((fail_count + 1))
  fi

  # 1. Per-CP regenerated kube-apiserver manifest --oidc- count == 7
  local m_errs=""
  for cp_name in "${CP_NODES[@]+"${CP_NODES[@]}"}"; do
    cp_map=$(mapping_for_node "$cp_name")
    if run_node "$cp_map" read-apiserver-manifest > "$WORK/apiserver-$cp_name.yaml" 2>"$WORK/apiserver-$cp_name.err"; then
      if run_helper oidc-manifest "$WORK/apiserver-$cp_name.yaml"; then
        [[ "$GATE_RES" == "PASS" ]] || m_errs="${m_errs:+${m_errs}; }${cp_name}: ${GATE_REASON}"
      else
        m_errs="${m_errs:+${m_errs}; }${cp_name}: ${GATE_REASON}"
      fi
    else
      m_errs="${m_errs:+${m_errs}; }${cp_name}: cannot read kube-apiserver.yaml"
    fi
  done
  if [[ -z "$m_errs" && ${#CP_NODES[@]} -gt 0 ]]; then
    add_gate post_oidc_manifests PASS "all ${#CP_NODES[@]} control-plane kube-apiserver manifests carry exact 7 --oidc-* flags"
  else
    add_gate post_oidc_manifests FAIL "${m_errs:-no control-plane nodes verified}"
    fail_count=$((fail_count + 1))
  fi

  # 2. kubeadm-config OIDC
  if kube -n kube-system get cm kubeadm-config -o jsonpath='{.data.ClusterConfiguration}' > "$WORK/post-cc.yaml" 2>/dev/null && [[ -s "$WORK/post-cc.yaml" ]]; then
    run_helper oidc-config "$WORK/post-cc.yaml" || true
    add_gate post_kubeadm_config_oidc "$GATE_RES" "$GATE_REASON"
    [[ "$GATE_RES" == "PASS" || "$GATE_RES" == "SKIP" ]] || fail_count=$((fail_count + 1))
  else
    add_gate post_kubeadm_config_oidc FAIL "cannot read kube-system/kubeadm-config"
    fail_count=$((fail_count + 1))
  fi

  # 3. Mirror pods count == control-plane nodes AND every image tag == expected_ver.
  # The mirror pod is re-created and not Ready for a short while after the static-pod restart, so poll (bounded).
  local mp_try=0 mp_max="${MIRROR_PODS_MAX_ATTEMPTS:-12}" mp_sleep="${MIRROR_PODS_SLEEP:-5}" mp_ok=0
  while :; do
    mp_try=$((mp_try + 1))
    if kube -n kube-system get pods -l component=kube-apiserver -o json > "$WORK/mirror-pods.json" 2>"$WORK/mp.err"; then
      run_helper mirror-pods "$WORK/mirror-pods.json" "$CONTROL_PLANE_COUNT" "$expected_ver" || true
      mp_ok=1
      [[ "$GATE_RES" == "PASS" || "$GATE_RES" == "SKIP" ]] && break
    else
      mp_ok=0
    fi
    ((mp_try < mp_max)) || break
    sleep "$mp_sleep"
  done
  if ((mp_ok == 1)); then
    add_gate post_apiserver_mirror_pods "$GATE_RES" "$GATE_REASON"
    [[ "$GATE_RES" == "PASS" || "$GATE_RES" == "SKIP" ]] || fail_count=$((fail_count + 1))
  else
    add_gate post_apiserver_mirror_pods FAIL "cannot list kube-apiserver mirror pods: $(cat "$WORK/mp.err")"
    fail_count=$((fail_count + 1))
  fi

  # 4. Every node reports target kubeletVersion
  if run_helper all-node-versions "$WORK/nodes.json" "$expected_ver"; then
    python3 -c 'import json,sys; [print(json.dumps(n)) for n in json.loads(sys.stdin.read()).get("nodes",[])]' <<< "$GATE_OUT" >> "$WORK/nodes.jsonl" 2>/dev/null || true
  fi
  add_gate post_node_versions "$GATE_RES" "$GATE_REASON"
  [[ "$GATE_RES" == "PASS" || "$GATE_RES" == "SKIP" ]] || fail_count=$((fail_count + 1))

  # 4b. D-K8SUP-HARDEN: package installs must not leave kubelet unit/drop-ins/config looser than 600 root:root
  local fm_errs="" fm_out
  for m in "${NODES[@]}"; do
    if fm_out=$(run_node "$m" check-node-file-modes 2>&1); then
      :
    else
      fm_errs="${fm_errs:+${fm_errs}; }${m%%=*}: $(printf '%s' "$fm_out" | tr '\n' ' ')"
    fi
  done
  if [[ -z "$fm_errs" ]]; then
    add_gate post_node_file_modes PASS "kubelet unit/drop-ins/config are <=600 root:root on all ${#NODES[@]} node(s)"
  else
    add_gate post_node_file_modes FAIL "$fm_errs"
    fail_count=$((fail_count + 1))
  fi

  # 5. scripts/test/verify-cluster.sh invoked (report its rc)
  if [[ -r "$VERIFY_CLUSTER_SCRIPT" ]]; then
    local vc_rc=0 vc_topology="${NARWHAL_TOPOLOGY:-}" vc_nodes=0
    # verify-cluster.sh defaults to NARWHAL_TOPOLOGY=ha (6 nodes / 3 CP). An explicit NARWHAL_TOPOLOGY is honoured as is;
    # otherwise only a measured 1-CP, 1-node cluster is verified as single. Anything else keeps the HA expectations.
    if [[ -z "$vc_topology" ]]; then
      vc_nodes=$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1])).get("items",[])))' "$WORK/nodes.json" 2>/dev/null || echo 0)
      if ((CONTROL_PLANE_COUNT == 1 && vc_nodes == 1)); then vc_topology=single; fi
    fi
    if [[ -n "$vc_topology" ]]; then export NARWHAL_TOPOLOGY="$vc_topology"; fi
    if [[ -n "$KUBECONFIG_PATH" ]]; then
      KUBECONFIG="$KUBECONFIG_PATH" bash "$VERIFY_CLUSTER_SCRIPT" > "$WORK/verify-cluster.log" 2>&1 || vc_rc=$?
    else
      bash "$VERIFY_CLUSTER_SCRIPT" > "$WORK/verify-cluster.log" 2>&1 || vc_rc=$?
    fi
    if ((vc_rc == 0)); then
      add_gate post_verify_cluster PASS "verify-cluster.sh passed (rc=0)"
    else
      add_gate post_verify_cluster FAIL "verify-cluster.sh failed (rc=${vc_rc})"
      fail_count=$((fail_count + 1))
    fi
  else
    add_gate post_verify_cluster FAIL "verify-cluster.sh not found at ${VERIFY_CLUSTER_SCRIPT}"
    fail_count=$((fail_count + 1))
  fi

  # 6. Optional --with-kube-bench (D-K8SUP-KUBE-BENCH)
  if ! run_kube_bench_verify "$expected_ver"; then
    fail_count=$((fail_count + 1))
  fi

  # 7. Optional --with-conformance (#453)
  if ((WITH_CONFORMANCE == 0)); then
    add_gate post_conformance SKIP "--with-conformance not requested"
  elif [[ -f "$CONFORMANCE_DIR/$CONFORMANCE_RUNNER" ]]; then
    # L3: exactly the #453 rehearsal runner (never "first *.sh"); `dry-run` = preflight + E2E_DRYRUN, rc propagated.
    local cf_rc=0 cf_ctx=""
    cf_ctx=$(kube config current-context 2>/dev/null || true)
    if [[ -n "$KUBECONFIG_PATH" ]]; then
      CONFORMANCE_CONTEXT="$cf_ctx" KUBECONFIG="$KUBECONFIG_PATH" bash "$CONFORMANCE_DIR/$CONFORMANCE_RUNNER" dry-run > "$WORK/conformance.log" 2>&1 || cf_rc=$?
    else
      CONFORMANCE_CONTEXT="$cf_ctx" bash "$CONFORMANCE_DIR/$CONFORMANCE_RUNNER" dry-run > "$WORK/conformance.log" 2>&1 || cf_rc=$?
    fi
    if ((cf_rc == 0)); then
      add_gate post_conformance PASS "${CONFORMANCE_RUNNER} dry-run passed (rc=0; rehearsal only, not certification evidence)"
    else
      add_gate post_conformance FAIL "${CONFORMANCE_RUNNER} dry-run failed (rc=${cf_rc})"
      fail_count=$((fail_count + 1))
    fi
  else
    add_gate post_conformance SKIP "${CONFORMANCE_DIR}/${CONFORMANCE_RUNNER} not present (#453 runner not merged here)"
  fi

  return $((fail_count > 0 ? 1 : 0))
}

run_rollback() {
  # D-K8SUP-ROLLBACK: restore manifests (unless etcd minor differs), patches, APT sources/keyring, kubeadm-config, packages.
  local rb_failed=0 m node role pre_ver kv cc_saved=0 rv="" rb_out="" etcd_mismatch_notes=()
  # Read by cleanup_and_report in k8s-upgrade-lib.sh
  # shellcheck disable=SC2034
  BACKUP_DIR="$ROLLBACK_DIR"
  load_cluster_basics || true
  if ! cluster_state_key; then
    add_gate cluster_state_key FAIL "cannot derive the cluster state key (python3 helper failed); nothing was rolled back"
    return 1
  fi
  # M1: recorded apply/resume state is only touched AFTER the nodes were restored (see the end of this function),
  # so a refused or failed rollback leaves the resume path intact.
  local ok_nodes=() cross_minor=0 cm_note=""
  if [[ -s "$WORK/nodes.json" ]]; then
    CONTROL_PLANE_COUNT=$(python3 -c 'import json,sys; items=json.load(open(sys.argv[1])).get("items",[]); print(sum(1 for n in items if "node-role.kubernetes.io/control-plane" in (n.get("metadata",{}).get("labels") or {}) or "node-role.kubernetes.io/master" in (n.get("metadata",{}).get("labels") or {})))' "$WORK/nodes.json" 2>/dev/null || echo 0)
  fi
  for m in "${NODES[@]}"; do
    node="${m%%=*}"
    role="unknown"
    pre_ver=""
    if [[ -s "$WORK/nodes.json" ]]; then
      local meta_line
      meta_line=$(python3 -c '
import json, sys
items = json.load(open(sys.argv[1], encoding="utf-8")).get("items") or []
for n in items:
    if (n.get("metadata") or {}).get("name") == sys.argv[2]:
        labels = (n.get("metadata") or {}).get("labels") or {}
        role = "control-plane" if ("node-role.kubernetes.io/control-plane" in labels or "node-role.kubernetes.io/master" in labels) else "worker"
        kv = ((n.get("status") or {}).get("nodeInfo") or {}).get("kubeletVersion", "")
        print(f"{role}\t{kv}")
        break
' "$WORK/nodes.json" "$node" 2>/dev/null || true)
      if [[ -n "$meta_line" ]]; then
        role="${meta_line%%	*}"
        pre_ver="${meta_line#*	}"
      fi
    fi
    if ((cc_saved == 0)) && run_node "$m" read-cluster-config-backup "$ROLLBACK_DIR" > "$WORK/restore-cc.yaml" 2>/dev/null && [[ -s "$WORK/restore-cc.yaml" ]]; then
      cc_saved=1
    fi
    rb_out=""
    if rb_out=$(run_node "$m" rollback-node "$ROLLBACK_DIR"); then
      printf '%s\n' "$rb_out"
      kv=$(printf '%s\n' "$rb_out" | awk -F= '/^ROLLBACK_KUBELET_VERSION=/{val=$2} END{print val}')
      if [[ -z "$kv" ]] && kube get node "$node" -o json > "$WORK/rb-node-$node.json" 2>/dev/null; then
        kv=$(python3 -c 'import json,sys; print(((json.load(open(sys.argv[1])).get("status") or {}).get("nodeInfo") or {}).get("kubeletVersion",""))' "$WORK/rb-node-$node.json" 2>/dev/null || true)
      fi
      [[ -n "$kv" ]] || kv="$pre_ver"
      if printf '%s\n' "$rb_out" | grep -q '^ROLLBACK_ETCD_MINOR_MISMATCH='; then
        etcd_mismatch_notes+=("${node}")
      fi
      ok_nodes+=("$node")
      if [[ -n "$pre_ver" && -n "$kv" && "$(printf '%s' "${pre_ver#v}" | awk -F. '{print $1"."$2}')" != "$(printf '%s' "${kv#v}" | awk -F. '{print $1"."$2}')" ]]; then
        cross_minor=1
        cm_note="${pre_ver} -> ${kv}"
      fi
      record_node "$node" "$role" "$kv" rollback PASS
      add_gate "rollback_${node}" PASS "restored manifests, patches, APT sources and packages on ${node}"
    else
      [[ -z "$rb_out" ]] || printf '%s\n' "$rb_out"
      record_node "$node" "$role" "$pre_ver" rollback FAIL
      add_gate "rollback_${node}" FAIL "rollback encountered error(s) on ${node}"
      rb_failed=1
    fi
  done
  local fm_errs="" fm_out
  for m in "${NODES[@]}"; do
    if ! fm_out=$(run_node "$m" check-node-file-modes 2>&1); then
      fm_errs="${fm_errs:+${fm_errs}; }${m%%=*}: $(printf '%s' "$fm_out" | tr '\n' ' ')"
    fi
  done
  if [[ -z "$fm_errs" ]]; then
    add_gate rollback_node_file_modes PASS "kubelet unit/drop-ins/config are <=600 root:root after package restore (D-K8SUP-HARDEN)"
  else
    add_gate rollback_node_file_modes FAIL "$fm_errs"
    rb_failed=1
  fi
  if ((cc_saved == 1)); then
    local api_ready=0 api_deadline=$((SECONDS + TIMEOUT)) api_body=""
    while true; do
      api_body=$(kube get --raw /readyz 2>/dev/null || true)
      if [[ "$api_body" == "ok" ]]; then
        api_ready=1
        break
      fi
      if ((SECONDS >= api_deadline)); then
        break
      fi
      sleep 2
    done
    if ((api_ready == 0)); then
      echo "ERROR: timed out after ${TIMEOUT}s waiting for API /readyz before restoring kubeadm-config; --rollback is idempotent and can be re-run once the API server is ready" >&2
      add_gate rollback_kubeadm_config FAIL "timed out after ${TIMEOUT}s waiting for API /readyz before restoring kube-system/kubeadm-config (--rollback is idempotent and can be re-run)"
      rb_failed=1
    else
      rv=$(kube -n kube-system get cm kubeadm-config -o jsonpath='{.metadata.resourceVersion}' 2>/dev/null || true)
      if [[ -n "$rv" ]] \
        && python3 "$HELPER" kubeadm-config-patch "$WORK/restore-cc.yaml" "$rv" "$WORK/cc-patch.json" \
        && kube -n kube-system patch cm kubeadm-config --type merge --patch-file "$WORK/cc-patch.json" >/dev/null; then
        add_gate rollback_kubeadm_config PASS "restored kube-system/kubeadm-config ClusterConfiguration (rv=${rv})"
      else
        add_gate rollback_kubeadm_config FAIL "failed to restore kube-system/kubeadm-config ClusterConfiguration (--rollback is idempotent and can be re-run)"
        rb_failed=1
      fi
    fi
  else
    add_gate rollback_kubeadm_config SKIP "no kubeadm-config backup found on target node(s)"
  fi
  # M1: update recorded state last. Full coverage + every node ok -> clear (a new plain --apply may start);
  # otherwise only the nodes that were really restored stop counting as completed.
  local st_json="" st_bdir="" uncovered="" want_csv=""
  for m in "${NODES[@]}"; do want_csv="${want_csv:+${want_csv},}${m%%=*}"; done
  st_json=$(python3 "$HELPER" state read "$STATE_DIR/state.json" "$CLUSTER_STATE_KEY" 2>/dev/null || true)
  if [[ -n "$st_json" ]]; then
    st_bdir=$(printf '%s' "$st_json" | json_field backupDir)
  fi
  if [[ -z "$st_json" ]]; then
    :
  elif [[ "$st_bdir" != "$ROLLBACK_DIR" ]]; then
    add_gate rollback_state SKIP "recorded run uses ${st_bdir}, not ${ROLLBACK_DIR}; its resume state was left untouched"
  else
    if [[ -s "$WORK/nodes.json" ]]; then
      uncovered=$(python3 -c '
import json, sys
want = set(sys.argv[2].split(","))
items = json.load(open(sys.argv[1], encoding="utf-8")).get("items") or []
print(",".join(sorted(n["metadata"]["name"] for n in items if n["metadata"]["name"] not in want)))
' "$WORK/nodes.json" "$want_csv" 2>/dev/null || echo "?")
    else
      uncovered="?"
    fi
    if ((rb_failed == 0)) && [[ -z "$uncovered" ]]; then
      if python3 "$HELPER" state clear "$STATE_DIR/state.json" "$CLUSTER_STATE_KEY"; then
        add_gate rollback_state PASS "every cluster node restored: recorded apply/resume state cleared"
      else
        add_gate rollback_state FAIL "could not clear recorded state in ${STATE_DIR}/state.json"
        rb_failed=1
      fi
    elif ((${#ok_nodes[@]} > 0)); then
      if python3 "$HELPER" state mark-rolled-back "$STATE_DIR/state.json" "$CLUSTER_STATE_KEY" "${ok_nodes[@]}"; then
        if [[ -z "$(python3 "$HELPER" state read "$STATE_DIR/state.json" "$CLUSTER_STATE_KEY" 2>/dev/null || true)" ]]; then
          add_gate rollback_state PASS "${ok_nodes[*]} marked rolled back; with the earlier rollbacks every cluster node is restored: recorded apply/resume state cleared"
        else
          add_gate rollback_state PASS "state kept; only ${ok_nodes[*]} marked rolled back (not covered or failed: ${uncovered:-failed nodes}); --apply --resume re-runs those nodes"
        fi
      else
        add_gate rollback_state FAIL "could not mark ${ok_nodes[*]} rolled back in ${STATE_DIR}/state.json"
        rb_failed=1
      fi
    else
      add_gate rollback_state SKIP "no node was restored; recorded state kept (--apply --resume path intact)"
    fi
  fi
  if ((cross_minor == 1)); then
    local cm_cfg="${ROLLBACK_DIR}/kubeadm-config.ClusterConfiguration.yaml"
    echo "NOTE (cross-minor rollback ${cm_note}): kube-proxy and CoreDNS were upgraded by 'kubeadm upgrade apply' and are NOT reverted by this rollback."
    echo "  After every control plane is back on the previous minor, re-apply that minor's addons from the first control plane with the restored kubeadm:"
    echo "    sudo kubeadm init phase addon kube-proxy --config ${cm_cfg}"
    echo "    sudo kubeadm init phase addon coredns --config ${cm_cfg}"
    echo "  If kubeadm refuses the bare ClusterConfiguration, set the images by hand: kubectl -n kube-system set image ds/kube-proxy kube-proxy=<previous image> and deploy/coredns coredns=<previous image> (verify with kubectl -n kube-system get ds,deploy -o wide)."
    add_gate rollback_addons_manual SKIP "cross-minor rollback ${cm_note}: kube-proxy/CoreDNS stay at the newer minor until re-applied (kubeadm init phase addon, see output)"
  fi
  if ((${#etcd_mismatch_notes[@]} > 0)); then
    add_gate rollback_etcd_manual SKIP "etcd.yaml restore refused on ${etcd_mismatch_notes[*]} due to etcd minor mismatch; follow the printed manual etcd restore procedure (D-K8SUP-ROLLBACK)"
  else
    add_gate rollback_etcd_manual SKIP "etcd snapshot restore is destructive and never executed automatically (D-K8SUP-ROLLBACK)"
  fi
  return "$rb_failed"
}
