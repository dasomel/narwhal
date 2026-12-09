#!/usr/bin/env python3
"""Cluster-keyed state and 512 KiB ConfigMap report helpers for k8s-upgrade.py."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile

REPORT_MAX_BYTES = 512 * 1024  # D-K8SUP-REPORT: 512 KiB UTF-8 cap
PHASE_HISTORY_KEYS = {
    "preflight": "lastPreflight",
    "apply": "lastApply",
    "verify": "lastVerify",
    "rollback": "lastRollback",
}


def cluster_key_for_url(server_url: str) -> str:
    norm = (server_url or "").strip() or "default"
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def _normalize_node(n: dict) -> dict:
    return {
        "name": str(n.get("name", "")),
        "role": str(n.get("role", "")),
        "kubeletVersion": str(n.get("kubeletVersion", "")),
        "step": str(n.get("step", "")),
        "result": str(n.get("result", "")),
    }


def _normalize_gates(gates_raw: list) -> list[dict]:
    gates = []
    for g in gates_raw or []:
        gr = g.get("result", "FAIL")
        assert gr in ("PASS", "FAIL", "SKIP"), f"invalid gate result {gr!r}"
        gates.append({"id": str(g.get("id", "")), "result": gr, "reason": str(g.get("reason", ""))})
    return gates


def _extract_existing_history(existing_cm_path: Path | None) -> dict[str, dict]:
    if existing_cm_path is None or not existing_cm_path.is_file():
        return {}
    raw_text = existing_cm_path.read_text(encoding="utf-8").strip()
    if not raw_text:
        return {}
    try:
        cm = json.loads(raw_text)
        rep_str = ((cm.get("data") or {}).get("report.json")) or ""
        if not rep_str:
            return {}
        old = json.loads(rep_str)
    except (json.JSONDecodeError, TypeError, AttributeError):
        return {}
    if not isinstance(old, dict):
        return {}
    history: dict[str, dict] = {}
    for hkey in PHASE_HISTORY_KEYS.values():
        val = old.get(hkey)
        if isinstance(val, dict):
            history[hkey] = val
    # Migrate a pre-history flat report into its matching last<Phase> slot if absent.
    old_phase = old.get("phase")
    if old_phase in PHASE_HISTORY_KEYS and PHASE_HISTORY_KEYS[old_phase] not in history:
        history[PHASE_HISTORY_KEYS[old_phase]] = {
            k: old[k]
            for k in (
                "phase",
                "result",
                "startedAt",
                "finishedAt",
                "currentVersion",
                "targetVersion",
                "controlPlaneCount",
                "nodes",
                "gates",
                "backupDir",
            )
            if k in old
        }
    return history


def build_report(
    spec_path: Path,
    out_report: Path,
    out_create: Path,
    out_patch: Path,
    rv: str,
    existing_cm_path: Path | None = None,
) -> None:
    # D-K8SUP-REPORT: schemaVersion "1", payload <= 512 KiB, preserve last<Phase> sub-objects.
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    phase = spec.get("phase", "")
    result = spec.get("result", "")
    assert phase in PHASE_HISTORY_KEYS, f"invalid phase {phase!r}"
    assert result in ("PASS", "FAIL"), f"invalid result {result!r}"
    gates = _normalize_gates(spec.get("gates") or [])
    nodes = [_normalize_node(n) for n in (spec.get("nodes") or [])]

    phase_entry = {
        "phase": phase,
        "result": result,
        "startedAt": str(spec.get("startedAt", "")),
        "finishedAt": str(spec.get("finishedAt", "")),
        "currentVersion": str(spec.get("currentVersion", "")),
        "targetVersion": str(spec.get("targetVersion", "")),
        "controlPlaneCount": int(spec.get("controlPlaneCount", 0)),
        "nodes": nodes,
        "gates": gates,
        "backupDir": str(spec.get("backupDir", "")),
    }

    history = _extract_existing_history(existing_cm_path)
    cur_hkey = PHASE_HISTORY_KEYS[phase]
    history[cur_hkey] = phase_entry

    report: dict[str, object] = {
        "schemaVersion": "1",
        **phase_entry,
    }
    for hkey in PHASE_HISTORY_KEYS.values():
        if hkey in history:
            report[hkey] = history[hkey]

    def encode(obj: dict) -> bytes:
        return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    def truncate_gate_list(glist: list, limit: int) -> None:
        for g in glist:
            if isinstance(g, dict) and isinstance(g.get("reason"), str) and len(g["reason"]) > limit:
                g["reason"] = g["reason"][: max(0, limit - 14)] + "...[truncated]"

    raw = encode(report)
    for limit in (2048, 512, 160, 48):
        if len(raw) <= REPORT_MAX_BYTES:
            break
        truncate_gate_list(report["gates"], limit)  # type: ignore[arg-type]
        for hkey in PHASE_HISTORY_KEYS.values():
            sub = report.get(hkey)
            if isinstance(sub, dict) and isinstance(sub.get("gates"), list):
                truncate_gate_list(sub["gates"], limit)
        raw = encode(report)

    # If accumulated history still pushes past 512 KiB, trim non-current historical entries first.
    if len(raw) > REPORT_MAX_BYTES:
        for hkey in ("lastPreflight", "lastVerify", "lastRollback", "lastApply"):
            if hkey == cur_hkey or hkey not in report:
                continue
            del report[hkey]
            raw = encode(report)
            if len(raw) <= REPORT_MAX_BYTES:
                break

    if len(raw) > REPORT_MAX_BYTES:
        raise ValueError(f"report payload exceeds {REPORT_MAX_BYTES} bytes ({len(raw)} bytes) even after truncation")

    report_str = raw.decode("utf-8")
    out_report.write_text(report_str, encoding="utf-8")
    cm_create = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": "narwhal-k8s-upgrade-report",
            "namespace": "kube-system",
            "labels": {"narwhal.io/upgrade-report": "kubernetes"},
        },
        "data": {"report.json": report_str},
    }
    out_create.write_text(json.dumps(cm_create, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
    patch_meta: dict[str, object] = {"labels": {"narwhal.io/upgrade-report": "kubernetes"}}
    if rv:
        patch_meta["resourceVersion"] = rv
    cm_patch = {"metadata": patch_meta, "data": {"report.json": report_str}}
    out_patch.write_text(json.dumps(cm_patch, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")


def write_atomic_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".state.")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
        os.replace(tmp, path)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _load_state_root(state_path: Path) -> dict:
    if not state_path.is_file():
        return {"schemaVersion": "1", "clusters": {}}
    raw = json.loads(state_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return {"schemaVersion": "1", "clusters": {}}
    if "clusters" not in raw or not isinstance(raw["clusters"], dict):
        return {"schemaVersion": "1", "clusters": {}}
    return raw


def state_cmd(action: str, state_path: Path, args: list[str]) -> None:
    if action == "cluster-key":
        print(cluster_key_for_url(args[0] if args else ""))
        return
    if not args:
        raise ValueError(f"state {action} requires cluster key")
    ckey = args[0]
    rest = args[1:]

    if action == "init":
        run_id, bdir, cur_v, tgt_v = rest[:4]
        server_url = rest[4] if len(rest) > 4 else ""
        drain_enabled = (rest[5] == "1") if len(rest) > 5 else False
        # D-K8SUP-FINISHED: every cluster node of this run; per-node rollbacks close the run once they cover all of it.
        all_nodes = sorted(n for n in (rest[6].split(",") if len(rest) > 6 else []) if n)
        root_st = _load_state_root(state_path)
        root_st["clusters"][ckey] = {
            "schemaVersion": "1",
            "clusterKey": ckey,
            "serverUrl": server_url,
            "runId": run_id,
            "backupDir": bdir,
            "currentVersion": cur_v,
            "targetVersion": tgt_v,
            "drainEnabled": drain_enabled,
            "allNodes": all_nodes,
            "checkpointDone": False,
            "finished": False,
            "completedNodes": [],
            "nodeSteps": {},
        }
        write_atomic_json(state_path, root_st)
    elif action == "read":
        expected_target = rest[0] if rest else ""
        if not state_path.is_file():
            raise ValueError(f"resume state file not found: {state_path}")
        root_st = _load_state_root(state_path)
        st = root_st["clusters"].get(ckey)
        if not isinstance(st, dict):
            raise ValueError(f"no state recorded for cluster {ckey}")
        if expected_target and st.get("targetVersion") != expected_target:
            raise ValueError(f"state targetVersion {st.get('targetVersion')!r} != requested {expected_target!r}")
        # A finished run (post-verify passed) has nothing left to resume.
        resumable = not st.get("finished") and bool(st.get("checkpointDone") or st.get("nodeSteps") or st.get("completedNodes"))
        out = dict(st)
        out["resumable"] = resumable
        print(json.dumps(out))
    elif action == "mark-checkpoint":
        root_st = _load_state_root(state_path)
        st = root_st["clusters"][ckey]
        st["checkpointDone"] = True
        write_atomic_json(state_path, root_st)
    elif action == "mark-finished":
        # H1: only a passing post-verify ends a run; until then a plain --apply must refuse to re-init.
        root_st = _load_state_root(state_path)
        root_st["clusters"][ckey]["finished"] = True
        write_atomic_json(state_path, root_st)
    elif action == "mark-rolled-back":
        # M1: a node restored from the checkpoint is no longer "completed" for --resume.
        root_st = _load_state_root(state_path)
        st = root_st["clusters"].get(ckey)
        if isinstance(st, dict):
            rolled = st.setdefault("rolledBackNodes", [])
            # Run node set: recorded allNodes; state written before it existed falls back to every node the run
            # touched (completed, with a recorded step, or already rolled back), so it can still be closed.
            run_nodes = set(st.get("allNodes") or []) or (
                set(st.get("completedNodes", [])) | set(st.get("nodeSteps", {})) | set(rolled)
            )
            for node in rest:
                st["completedNodes"] = [n for n in st.get("completedNodes", []) if n != node]
                st.get("nodeSteps", {}).pop(node, None)
                if node not in rolled:
                    rolled.append(node)
            if run_nodes and run_nodes <= set(rolled) | set(rest):
                # Every node of the run was restored (possibly by separate per-node rollbacks): the run is closed.
                del root_st["clusters"][ckey]
            write_atomic_json(state_path, root_st)
    elif action == "mark-step":
        node, step, status = rest[:3]
        if status not in ("started", "done"):
            raise ValueError(f"invalid step status {status!r}")
        root_st = _load_state_root(state_path)
        st = root_st["clusters"][ckey]
        node_steps = st.setdefault("nodeSteps", {})
        entry = node_steps.get(node)
        if not isinstance(entry, dict):
            entry = {"current": "", "completed": []}
        entry["current"] = step
        completed = entry.setdefault("completed", [])
        if status == "done" and step not in completed:
            completed.append(step)
        if step == "done" and status == "done" and node not in st.setdefault("completedNodes", []):
            st["completedNodes"].append(node)
        node_steps[node] = entry
        # A node being re-applied (--resume after a rollback) no longer counts as restored.
        st["rolledBackNodes"] = [n for n in st.get("rolledBackNodes", []) if n != node]
        write_atomic_json(state_path, root_st)
    elif action == "clear":
        if state_path.is_file():
            root_st = _load_state_root(state_path)
            if ckey in root_st["clusters"]:
                del root_st["clusters"][ckey]
                write_atomic_json(state_path, root_st)
    else:
        raise ValueError(f"unknown state action: {action}")
