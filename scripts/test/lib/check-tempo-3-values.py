#!/usr/bin/env python3
"""R491: Tempo 3.x values migration and the vParquet2 upgrade guard (D-vparquet2, chart 3.2.2 / Tempo 3.1.2).

Pins, in the GitOps Application and the 08-2 bootstrap install:
1. chart 3.2.2 and image tag 3.1.2 agree with scripts/airgap/images.txt, image-digests.tsv and VERSIONS.md;
2. no Tempo 2.x value survives: tempo.memBallastSizeMbs (flag removed in 3.0), tempo.ingester,
   tempo.metricsGenerator.traces_storage and a hand-written top-level `config` (they are silently ignored or
   break the chart-rendered 3.x config); GOMEMLIMIT stays below limits.memory;
3. the pre-upgrade guard exists: scripts/verify/tempo-block-version-audit.py, docs/runbooks/tempo-3-upgrade.md
   (audit, rollout, rollback) and R490/R491 are wired with --mutation-verify;
4. offline `helm template` of tempo-3.2.2 (when a chart copy exists) renders image 3.1.2, no -mem-ballast arg,
   backend_scheduler/backend_worker with the 24h retention, no ingester/compactor blocks, OTLP gRPC only.
Run from the repo root; --mutation-verify proves each pin is enforced."""
import glob
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
FILES = {
    "app": "gitops/charts/narwhal-apps/templates/tempo.yaml",
    "boot": "scripts/cluster/08-2-monitoring.sh",
    "images": "scripts/airgap/images.txt",
    "digests": "scripts/airgap/lib/image-digests.tsv",
    "versions": "VERSIONS.md",
    "runbook": "docs/runbooks/tempo-3-upgrade.md",
    "audit": "scripts/verify/tempo-block-version-audit.py",
    "reg": "scripts/test/regression-check-kakao.sh",
}
CHART, TAG = "3.2.2", "3.1.2"
REMOVED_TEMPO_KEYS = ("memBallastSizeMbs", "ingester", "compactor")
RUNBOOK_ANCHORS = ("## 1. Audit", "tempo-block-version-audit.py", "## 2. Roll out", "## 4. Rollback", "vParquet5")


def values_object(text):
    return yaml.safe_load(text)["spec"]["source"]["helm"]["valuesObject"]


def k8s_bytes(q):
    """Kubernetes resource quantity (limits.memory): binary suffix Ki/Mi/Gi/Ti, no B."""
    m = re.fullmatch(r"(\d+)(Ki|Mi|Gi|Ti)", str(q))
    return int(m[1]) * 1024 ** (1 + ("Ki", "Mi", "Gi", "Ti").index(m[2])) if m else None


def go_bytes(q):
    """Go runtime GOMEMLIMIT: bytes with an optional B/KiB/MiB/GiB/TiB suffix (pkg.go.dev/runtime, "GOMEMLIMIT").
    `Mi`/`Gi` are Kubernetes forms the Go runtime rejects, so they are not accepted here."""
    m = re.fullmatch(r"(\d+)(B|KiB|MiB|GiB|TiB)?", str(q))
    return int(m[1]) * (1024 ** ("B", "KiB", "MiB", "GiB", "TiB").index(m[2] or "B")) if m else None


def check_texts(t):
    errs = []
    app, boot = t["app"], t["boot"]
    if not re.search(rf"^\s*targetRevision:\s*{re.escape(CHART)}\s*$", app, re.M):
        errs.append(f"tempo.yaml targetRevision must be {CHART}")
    vals = values_object(app)
    tempo = vals.get("tempo") or {}
    if tempo.get("tag") != TAG:
        errs.append(f"tempo.yaml tempo.tag must be {TAG}, got {tempo.get('tag')!r}")
    for key in REMOVED_TEMPO_KEYS:
        if key in tempo:
            errs.append(f"tempo.yaml tempo.{key} is a Tempo 2.x value removed in 3.0")
    if "traces_storage" in (tempo.get("metricsGenerator") or {}):
        errs.append("tempo.yaml tempo.metricsGenerator.traces_storage was removed in chart 3.0.0")
    if "config" in vals:
        errs.append("tempo.yaml must not override the chart-rendered `config` (3.x blocks would be lost)")
    env = {e.get("name"): e.get("value") for e in tempo.get("extraEnv") or []}
    limit = k8s_bytes(((tempo.get("resources") or {}).get("limits") or {}).get("memory"))
    gml = go_bytes(env.get("GOMEMLIMIT"))
    if gml is None or limit is None or gml >= limit:
        errs.append(f"tempo.yaml GOMEMLIMIT ({env.get('GOMEMLIMIT')}) must be a Go size (B/KiB/MiB/GiB/TiB, not Mi/Gi) below limits.memory")
    protos = (((tempo.get("receivers") or {}).get("otlp") or {}).get("protocols")) or {}
    if "http" not in protos or protos["http"] is not None:
        errs.append("tempo.yaml must keep OTLP/HTTP disabled (http: null, #691)")

    m = re.search(r"helm upgrade --install tempo.*?TEMPO_OK=true", boot, re.S)
    cmd = m[0] if m else ""
    if f"--version {CHART} " not in cmd:
        errs.append(f"08-2-monitoring.sh tempo install must use --version {CHART}")
    if f"--set tempo.tag={TAG} " not in cmd:
        errs.append(f"08-2-monitoring.sh tempo install must use --set tempo.tag={TAG}")
    if "memBallast" in cmd or "tag=2.9.0" in cmd:
        errs.append("08-2-monitoring.sh tempo install still carries a 2.x value")

    if f"docker.io/grafana/tempo:{TAG}\n" not in t["images"]:
        errs.append(f"images.txt must list docker.io/grafana/tempo:{TAG}")
    if re.search(r"docker\.io/grafana/tempo:(?!%s\n)" % re.escape(TAG), t["images"]):
        errs.append("images.txt lists another docker.io/grafana/tempo tag")
    if not re.search(rf"^docker\.io/grafana/tempo:{re.escape(TAG)}\tsha256:[0-9a-f]{{64}}\t", t["digests"], re.M):
        errs.append(f"image-digests.tsv needs a sha256 row for docker.io/grafana/tempo:{TAG}")
    row = next((l for l in t["versions"].splitlines() if l.startswith("| Tempo ")), "")
    if f"v{TAG}" not in row or f"chart {CHART}" not in row:
        errs.append(f"VERSIONS.md Tempo row must state v{TAG} and chart {CHART}")

    for anchor in RUNBOOK_ANCHORS:
        if anchor not in t["runbook"]:
            errs.append(f"docs/runbooks/tempo-3-upgrade.md lost {anchor!r}")
    if 'OK = ("vParquet4", "vParquet5")' not in t["audit"] or "sys.argv" in t["audit"]:
        errs.append("tempo-block-version-audit.py must accept only vParquet4/5 (+ warn vParquet3) and read keys from stdin only")
    for rid, script in (("R490", "check-tempo-block-audit.py"), ("R491", "check-tempo-3-values.py")):
        if f"check {rid} " not in t["reg"] or f"{script} --mutation-verify" not in t["reg"]:
            errs.append(f"regression-check-kakao.sh must wire {rid} with {script} --mutation-verify")
    return errs


def chart_version(path):
    """Version of a chart directory (Chart.yaml) or of a packaged tempo-<ver>.tgz (from its file name); None if unknown."""
    p = Path(path)
    if p.is_dir():
        f = p / "Chart.yaml"
        return (yaml.safe_load(f.read_text(encoding="utf-8")) or {}).get("version") if f.is_file() else None
    m = re.fullmatch(r"tempo-(\d+\.\d+\.\d+)\.tgz", p.name)
    return m[1] if m else None


def find_chart(root):
    """A local copy of the pinned chart. A copy of another version is never used (it would render the wrong chart)."""
    for base in (root, *root.parents[:3]):
        for pat in (f".review/charts/tempo-{CHART}", ".review/charts/tempo", f"narwhal-airgap-bundle-*/charts/tempo-{CHART}.tgz"):
            for hit in sorted(glob.glob(str(base / pat))):
                v = chart_version(hit)
                if v == CHART:
                    return hit
                print(f"WARN: ignoring chart copy {hit}: version {v!r}, pinned {CHART}")
    return None


def verify_helm_render(root, app_text):
    chart = find_chart(root)
    if not chart:
        print(f"SKIP: offline helm render did NOT run: no tempo chart {CHART} copy found "
              f"(.review/charts/tempo-{CHART}, .review/charts/tempo, or an airgap bundle tempo-{CHART}.tgz); "
              "the rendered-chart asserts (image, no ballast arg, 24h retention, OTLP gRPC only) were not checked")
        return False
    with tempfile.NamedTemporaryFile("w", suffix=".yaml") as f:
        yaml.safe_dump(values_object(app_text), f)
        f.flush()
        out = subprocess.check_output(["helm", "template", "tempo", chart, "-n", "monitoring", "-f", f.name], text=True)
    docs = [d for d in yaml.safe_load_all(out) if d]
    sts = next(d for d in docs if d["kind"] == "StatefulSet")
    c = sts["spec"]["template"]["spec"]["containers"][0]
    assert c["image"] == f"docker.io/grafana/tempo:{TAG}", c["image"]
    assert not any("mem-ballast" in a for a in c.get("args", [])), c.get("args")
    cfg = yaml.safe_load(next(d for d in docs if d["kind"] == "ConfigMap" and "tempo.yaml" in d.get("data", {}))["data"]["tempo.yaml"])
    assert cfg["backend_worker"]["compaction"]["block_retention"] == "24h", cfg.get("backend_worker")
    assert "ingester" not in cfg and "compactor" not in cfg, "2.x blocks rendered"
    assert set(cfg["distributor"]["receivers"]["otlp"]["protocols"]) == {"grpc"}, cfg["distributor"]
    assert cfg["storage"]["trace"]["backend"] == "s3" and cfg["storage"]["trace"]["wal"]["path"] == "/var/tempo/wal"
    assert any(d["kind"] == "Service" and d["metadata"]["name"] == "tempo-headless" for d in docs), "headless Service"
    return True


MUTATIONS = [
    ("chart reverted to 2.2.3", "app", "targetRevision: 3.2.2", "targetRevision: 2.2.3"),
    ("image tag reverted to 2.9.0", "app", "tag: 3.1.2", "tag: 2.9.0"),
    ("ballast value brought back", "app", "          extraEnv:\n", "          memBallastSizeMbs: 0\n          extraEnv:\n"),
    ("ingester block brought back", "app", "          extraEnv:\n", "          ingester: {}\n          extraEnv:\n"),
    ("GOMEMLIMIT in Kubernetes form", "app", "value: 1280MiB", "value: 1280Mi"),
    ("GOMEMLIMIT above the limit", "app", "value: 1280MiB", "value: 2048MiB"),
    ("OTLP/HTTP re-enabled", "app", "                http: null\n", "                http:\n                  endpoint: 0.0.0.0:4318\n"),
    ("bootstrap chart reverted", "boot", "--version 3.2.2 \\\n    --set tempo.tag=3.1.2", "--version 2.2.3 \\\n    --set tempo.tag=3.1.2"),
    ("bootstrap tag reverted", "boot", "--set tempo.tag=3.1.2 ", "--set tempo.tag=2.9.0 "),
    ("images.txt keeps the old tag", "images", f"docker.io/grafana/tempo:{TAG}\n", "docker.io/grafana/tempo:2.9.0\n"),
    ("digest row dropped", "digests", f"docker.io/grafana/tempo:{TAG}\t", f"docker.io/grafana/tempo-x:{TAG}\t"),
    ("VERSIONS.md row stale", "versions", "| Tempo | v3.1.2 (chart 3.2.2", "| Tempo | v2.9.0 (chart 2.2.3"),
    ("runbook loses the rollback", "runbook", "## 4. Rollback", "## 4. Notes"),
    ("audit reads argv", "audit", "ak, sk, bucket = [", "ak, sk, bucket = sys.argv[1:] or ["),
    ("audit accepts vParquet2", "audit", 'OK = ("vParquet4", "vParquet5")', 'OK = ("vParquet2", "vParquet4", "vParquet5")'),
    ("R490 wiring dropped", "reg", "check R490 ", "check R9990 "),
    ("R491 wiring dropped", "reg", "check-tempo-3-values.py --mutation-verify", "check-tempo-3-values.py"),
]


def parser_cases():
    """GOMEMLIMIT follows Go's grammar, limits.memory follows Kubernetes' (#1056)."""
    assert go_bytes("1280MiB") == 1280 * 2**20 and go_bytes("2GiB") == 2 * 2**30 and go_bytes("1048576") == 2**20
    assert go_bytes("5B") == 5 and go_bytes("1TiB") == 2**40
    for bad in ("1280Mi", "2Gi", "1280", "1.5GiB", "1280MB", "1280mib", "", None):
        assert bad == "1280" or go_bytes(bad) is None, bad  # a bare number is valid Go (bytes)
    assert k8s_bytes("1536Mi") == 1536 * 2**20 and k8s_bytes("2Gi") == 2 * 2**30
    assert k8s_bytes("1536MiB") is None and k8s_bytes("1536M") is None and k8s_bytes(None) is None
    # chart copy selection: wrong-version copies are ignored, never rendered
    with tempfile.TemporaryDirectory() as d:
        r = Path(d, "repo", "x", "y", "z")
        (r / ".review/charts/tempo").mkdir(parents=True)
        (r / ".review/charts/tempo/Chart.yaml").write_text("version: 2.2.3\n")
        assert chart_version(r / ".review/charts/tempo") == "2.2.3" and find_chart(r) is None
        (r / ".review/charts/tempo/Chart.yaml").write_text(f"version: {CHART}\n")
        assert find_chart(r) == str(r / ".review/charts/tempo")


def main():
    parser_cases()
    texts = {k: (ROOT / p).read_text(encoding="utf-8") for k, p in FILES.items()}
    errs = check_texts(texts)
    if errs:
        print("\n".join(f"ERROR: {e}" for e in errs))
        return 1
    rendered = verify_helm_render(ROOT, texts["app"])
    if "--mutation-verify" in sys.argv:
        for name, key, old, new in MUTATIONS:
            if texts[key].count(old) < 1:
                print(f"FAIL: mutation anchor missing: {name}")
                return 1
            mutated = dict(texts, **{key: texts[key].replace(old, new, 1)})
            if not check_texts(mutated):
                print(f"FAIL: mutation not rejected: {name}")
                return 1
        print(f"mutations: {len(MUTATIONS)} rejected")
    print("PASS: R491 tempo 3.x values and upgrade guard pinned"
          + ("" if rendered else " (offline helm render SKIPPED: no tempo-%s chart copy)" % CHART))
    return 0


if __name__ == "__main__":
    sys.exit(main())
