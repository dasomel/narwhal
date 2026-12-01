#!/usr/bin/env python3
"""R310: the backup storage path must be Burstable and bounded (D-sw-qos, D-datapath-qos, D-SEAWEEDFS-S3-OOM)."""
from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
FILES = {
    "seaweedfs": "gitops/charts/narwhal-apps/templates/seaweedfs.yaml",
    "velero": "gitops/charts/narwhal-apps/templates/velero.yaml",
    "storage_sh": "scripts/cluster/08-4-storage.sh",
}

# Memory floors (MiB): at rest filer ~94, s3 ~51 (p95 81, max 458 during harbor-registry PVB,
# cgroup-OOMKilled 2026-11-29 at anon-rss 507Mi vs 512Mi limit -> D-SEAWEEDFS-S3-OOM raises s3 to 1Gi),
# volume ~30, master ~26.
LIMIT_FLOOR = {"master": 256, "volume": 256, "filer": 512, "s3": 1024}
REQUEST_FLOOR = {"master": 32, "volume": 32, "filer": 128, "s3": 64}
DATAPATH_LIMIT_FLOOR = 512
GO_MEMLIMIT_RE = re.compile(r"^([1-9][0-9]*)(B|KiB|MiB|GiB|TiB)$")
UPLOAD_LIMIT_RE = re.compile(r"^-concurrentUploadLimitMB=([0-9]+)$")


def mib(q) -> float:
    q = str(q)
    for suf, mult in (("Gi", 1024), ("Mi", 1), ("Ki", 1 / 1024)):
        if q.endswith(suf):
            return float(q[: -len(suf)]) * mult
    return float(q) / (1024 * 1024)


def go_memlimit_mib(q) -> float | None:
    if not isinstance(q, str):
        return None
    m = GO_MEMLIMIT_RE.match(q)
    if not m:
        return None
    val = int(m.group(1))
    mult = {"B": 1 / (1024 * 1024), "KiB": 1 / 1024, "MiB": 1, "GiB": 1024, "TiB": 1024 * 1024}[m.group(2)]
    return val * mult


def _extract_heredoc(text: str, marker: str) -> dict:
    if text.count(marker) != 1:
        raise ValueError(f"expected one heredoc for {marker!r}")
    return yaml.safe_load(text.split(marker, 1)[1].split("\nEOF\n", 1)[0])


def _check_seaweedfs(values: dict, label: str, errors: list[str]) -> None:
    for comp in ("master", "volume", "filer", "s3"):
        res = (values.get(comp) or {}).get("resources") or {}
        if not (res.get("requests") or {}).get("memory"):
            errors.append(f"{label} {comp}: no memory request (BestEffort)")
        if not (res.get("requests") or {}).get("cpu"):
            errors.append(f"{label} {comp}: no cpu request")
        if not (res.get("limits") or {}).get("memory"):
            errors.append(f"{label} {comp}: no memory limit")
            continue
        if mib(res["limits"]["memory"]) < LIMIT_FLOOR[comp]:
            errors.append(f"{label} {comp}: memory limit below {LIMIT_FLOOR[comp]}Mi")
        if (res.get("requests") or {}).get("memory") and mib(res["requests"]["memory"]) < REQUEST_FLOOR[comp]:
            errors.append(f"{label} {comp}: memory request below {REQUEST_FLOOR[comp]}Mi")

    s3 = values.get("s3") or {}
    extra_args = s3.get("extraArgs")
    upload_limits = []
    if isinstance(extra_args, list):
        for arg in extra_args:
            m = UPLOAD_LIMIT_RE.match(str(arg))
            if m:
                upload_limits.append(int(m.group(1)))
    if len(upload_limits) != 1 or not (1 <= upload_limits[0] <= 256):
        errors.append(f"{label} s3: extraArgs must set one positive -concurrentUploadLimitMB<=256 (D-SEAWEEDFS-S3-OOM)")

    env = s3.get("extraEnvironmentVars") or {}
    raw_gml = env.get("GOMEMLIMIT") if isinstance(env, dict) else None
    gml_mib = go_memlimit_mib(raw_gml)
    s3_lim_raw = ((s3.get("resources") or {}).get("limits") or {}).get("memory")
    if gml_mib is None:
        errors.append(f"{label} s3: extraEnvironmentVars.GOMEMLIMIT missing or invalid Go memory limit (D-SEAWEEDFS-S3-OOM)")
    elif s3_lim_raw and gml_mib >= mib(s3_lim_raw):
        errors.append(f"{label} s3: GOMEMLIMIT ({raw_gml}) must be strictly below limits.memory ({s3_lim_raw})")


def validate(root: Path) -> list[str]:
    errors: list[str] = []
    sw = yaml.safe_load((root / FILES["seaweedfs"]).read_text(encoding="utf-8"))
    values = sw["spec"]["source"]["helm"]["valuesObject"]
    _check_seaweedfs(values, "gitops seaweedfs", errors)

    sh_text = (root / FILES["storage_sh"]).read_text(encoding="utf-8")
    sh_sw = _extract_heredoc(sh_text, "cat > /tmp/seaweedfs-values.yaml <<'EOF'\n")
    _check_seaweedfs(sh_sw, "08-4 seaweedfs", errors)

    for comp in ("master", "volume", "filer", "s3"):
        if (sh_sw.get(comp) or {}).get("resources") != (values.get(comp) or {}).get("resources"):
            errors.append(f"seaweedfs {comp}: 08-4-storage.sh resources drift from GitOps")
    if (sh_sw.get("s3") or {}).get("extraArgs") != (values.get("s3") or {}).get("extraArgs"):
        errors.append("seaweedfs s3: 08-4-storage.sh extraArgs drift from GitOps")
    if (sh_sw.get("s3") or {}).get("extraEnvironmentVars") != (values.get("s3") or {}).get("extraEnvironmentVars"):
        errors.append("seaweedfs s3: 08-4-storage.sh extraEnvironmentVars drift from GitOps")

    # velero.yaml has no Helm template directives; parse the ConfigMap JSON out of it.
    vel = yaml.safe_load((root / FILES["velero"]).read_text(encoding="utf-8"))
    objs = vel["spec"]["source"]["helm"]["valuesObject"].get("extraObjects", [])
    cm = [o for o in objs if o.get("metadata", {}).get("name") == "velero-node-agent-config"]
    if len(cm) != 1:
        errors.append("velero-node-agent-config ConfigMap not found exactly once")
    else:
        cfg = json.loads(cm[0]["data"]["node-agent-config.json"])
        if cfg.get("loadConcurrency", {}).get("globalConfig") != 1:
            errors.append("node-agent config: loadConcurrency.globalConfig must be 1")
        pr = cfg.get("podResources", {})
        for k in ("cpuRequest", "memoryRequest", "memoryLimit"):
            if not pr.get(k):
                errors.append(f"node-agent config: podResources.{k} missing")
        if pr.get("memoryLimit") and mib(pr["memoryLimit"]) < DATAPATH_LIMIT_FLOOR:
            errors.append(f"node-agent config: podResources.memoryLimit below {DATAPATH_LIMIT_FLOOR}Mi")
        if "podLabels" not in cfg:
            errors.append("node-agent config: podLabels (D-datapath-labels) lost")

    return errors


def mutation_verify(root: Path) -> int:
    sources = {k: (root / rel).read_text(encoding="utf-8") for k, rel in FILES.items()}
    mutations = [
        ("drop s3 concurrentUploadLimitMB in GitOps", "seaweedfs", '          extraArgs:\n            - "-concurrentUploadLimitMB=128"\n', ""),
        ("set s3 concurrentUploadLimitMB=0 (unlimited) in GitOps", "seaweedfs", '- "-concurrentUploadLimitMB=128"', '- "-concurrentUploadLimitMB=0"'),
        ("drop s3 GOMEMLIMIT in GitOps", "seaweedfs", '          extraEnvironmentVars:\n            GOMEMLIMIT: "896MiB"\n', ""),
        ("set s3 GOMEMLIMIT equal to 1Gi limit", "seaweedfs", 'GOMEMLIMIT: "896MiB"', 'GOMEMLIMIT: "1GiB"'),
        ("set s3 GOMEMLIMIT above 1Gi limit", "seaweedfs", 'GOMEMLIMIT: "896MiB"', 'GOMEMLIMIT: "1200MiB"'),
        ("set s3 GOMEMLIMIT invalid Go unit", "seaweedfs", 'GOMEMLIMIT: "896MiB"', 'GOMEMLIMIT: "896Mi"'),
        ("revert s3 limits.memory to 512Mi in GitOps", "seaweedfs", "memory: 96Mi\n            limits:\n              memory: 1Gi", "memory: 96Mi\n            limits:\n              memory: 512Mi"),
        ("bootstrap/GitOps drift: s3 limits.memory in 08-4", "storage_sh", "memory: 96Mi\n    limits:\n      memory: 1Gi", "memory: 96Mi\n    limits:\n      memory: 512Mi"),
        ("bootstrap/GitOps drift: drop concurrentUploadLimitMB in 08-4", "storage_sh", '  extraArgs:\n    - "-concurrentUploadLimitMB=128"\n', ""),
        ("bootstrap/GitOps drift: drop GOMEMLIMIT in 08-4", "storage_sh", '  extraEnvironmentVars:\n    GOMEMLIMIT: "896MiB"\n', ""),
        ("bootstrap/GitOps drift: different valid GOMEMLIMIT in 08-4", "storage_sh", 'GOMEMLIMIT: "896MiB"', 'GOMEMLIMIT: "768MiB"'),
        ("bootstrap/GitOps drift: different valid upload limit in 08-4", "storage_sh", '- "-concurrentUploadLimitMB=128"', '- "-concurrentUploadLimitMB=64"'),
        ("master loses memory request (BestEffort)", "seaweedfs", "cpu: 25m\n              memory: 64Mi", "cpu: 25m"),
        ("velero loadConcurrency raised", "velero", '"globalConfig": 1', '"globalConfig": 2'),
        ("velero podResources.memoryLimit below floor", "velero", '"memoryLimit": "1Gi"', '"memoryLimit": "256Mi"'),
    ]
    with tempfile.TemporaryDirectory(prefix="r310-") as tmp:
        fixture = Path(tmp)
        for rel in FILES.values():
            (fixture / rel).parent.mkdir(parents=True, exist_ok=True)
        for label, key, old, new in mutations:
            for k, rel in FILES.items():
                (fixture / rel).write_text(sources[k], encoding="utf-8")
            assert old in sources[key], f"mutation anchor missing for {label!r} in {key}: {old!r}"
            (fixture / FILES[key]).write_text(sources[key].replace(old, new, 1), encoding="utf-8")
            if not validate(fixture):
                raise AssertionError(f"mutation survived: {label}")
    return len(mutations)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--mutation-verify", action="store_true")
    args = parser.parse_args()
    errors = validate(args.root)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    if args.mutation_verify:
        caught = mutation_verify(args.root)
        print(f"PASS: R310 backup path QoS + SeaweedFS S3 memory bounds ({caught} mutations rejected)")
    else:
        print("PASS: R310 backup path QoS + SeaweedFS S3 memory bounds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
