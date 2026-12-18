#!/usr/bin/env python3
"""R494: the SeaweedFS S3 gateway runs no Lance namespace listener (D-SWFS-LANCE-OFF, #1043, source PR #1038).

Chart 4.56+ defaults `s3.lancePort: 9101`: weed s3 starts `-port.lance=9101`, the container exposes
`swfs-lance` and Service seaweedfs-s3 publishes it; chart 4.34 had none of that. Nothing in Narwhal uses Lance,
and under D-s3auth every listener beside the authenticated :8333 is surface without a consumer. 0 disables
the flag, the container port, the Service port and the Lance ingress/worker container together (chart
templates s3/s3-deployment.yaml, s3/s3-service.yaml, s3/s3-lance-ingress.yaml, shared/networkpolicy.yaml).

Checks (run from the repo root):
1. the GitOps Application and the 08-4 bootstrap values both set s3.lancePort to the integer 0, no `--set` in
   08-4 reintroduces it, neither enables lanceIngress or the worker, and both pin the same chart;
2. no GitOps resource or script references the Lance port (9101 / swfs-lance): a consumer would be cut off;
3. when a seaweedfs chart copy exists (env SEAWEEDFS_CHART, or .review/charts/seaweedfs, or
   narwhal-airgap-bundle-*/charts/seaweedfs-<ver>.tgz in the repo or a parent), `helm template` of both values
   sources renders `-port.lance=0` and no 9101 / swfs-lance anywhere, and a control render with the chart
   default does contain them (so the rendered assertion cannot pass vacuously); otherwise this part is skipped;
4. R494 is wired into regression-check-kakao.sh with --mutation-verify.
--mutation-verify proves each rule fires."""
import glob
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
FILES = {
    "app": "gitops/charts/narwhal-apps/templates/seaweedfs.yaml",
    "boot": "scripts/cluster/08-4-storage.sh",
    "reg": "scripts/test/regression-check-kakao.sh",
}
# Where a consumer of the Lance port would have to be declared (netpol, quota, scripts, other Applications).
SCAN_GLOBS = ("gitops/resources/*.yaml", "gitops/charts/narwhal-apps/templates/*.yaml", "scripts/cluster/*.sh",
              "scripts/common/*.sh")
SCAN_SKIP = {"scripts/cluster/08-4-storage.sh", "gitops/charts/narwhal-apps/templates/seaweedfs.yaml"}
LANCE_REF = re.compile(r"\b9101\b|swfs-lance")


def app_values(text):
    return yaml.safe_load(text)["spec"]["source"]["helm"]["valuesObject"]


def boot_values(text):
    m = re.search(r"cat > /tmp/seaweedfs-values\.yaml <<'EOF'\n(.*?)^EOF\n", text, re.S | re.M)
    return yaml.safe_load(m.group(1)) if m else None


def boot_helm_cmd(text):
    m = re.search(r"helm upgrade --install seaweedfs .*?SEAWEEDFS_OK=true", text, re.S)
    return m.group(0) if m else ""


def lance_errors(label, vals):
    errs = []
    s3 = (vals or {}).get("s3") or {}
    lp = s3.get("lancePort", "<unset: chart default 9101>")
    if not (isinstance(lp, int) and not isinstance(lp, bool) and lp == 0):
        errs.append(f"{label}: s3.lancePort must be the integer 0 (got {lp!r}); chart 4.56+ defaults to 9101")
    if (s3.get("lanceIngress") or {}).get("enabled"):
        errs.append(f"{label}: s3.lanceIngress.enabled must stay off")
    if ((vals or {}).get("worker") or {}).get("enabled"):
        errs.append(f"{label}: worker.enabled would add the Lance worker container")
    if ((vals or {}).get("allInOne") or {}).get("enabled"):
        errs.append(f"{label}: allInOne.enabled bypasses the s3 component values")
    return errs


def static_errors(t, root=ROOT):
    errs = []
    errs += lance_errors("seaweedfs.yaml", app_values(t["app"]))
    bv = boot_values(t["boot"])
    if bv is None:
        errs.append("08-4-storage.sh: seaweedfs values heredoc (cat > /tmp/seaweedfs-values.yaml <<'EOF') not found")
    else:
        errs += lance_errors("08-4-storage.sh", bv)
    cmd = boot_helm_cmd(t["boot"])
    if not cmd:
        errs.append("08-4-storage.sh: seaweedfs helm upgrade --install block not found")
    elif re.search(r"--set(?:-string)?\s+['\"]?(?:s3\.lance|worker\.enabled|allInOne\.enabled)", cmd):
        errs.append("08-4-storage.sh: a --set overrides the Lance/worker/allInOne values")
    rev = re.search(r"^\s*targetRevision:\s*(\S+)\s*$", t["app"], re.M)
    ver = re.search(r"--version\s+(\S+)", cmd)
    if not rev or not ver or rev.group(1) != ver.group(1):
        errs.append(f"GitOps targetRevision {rev and rev.group(1)} and 08-4 --version {ver and ver.group(1)} must agree")
    if "check R494 " not in t["reg"] or "check-seaweedfs-lance-off.py --mutation-verify" not in t["reg"]:
        errs.append("regression-check-kakao.sh must wire R494 with check-seaweedfs-lance-off.py --mutation-verify")
    if root is not None:
        for pat in SCAN_GLOBS:
            for p in sorted(glob.glob(str(root / pat))):
                rel = str(Path(p).relative_to(root))
                if rel in SCAN_SKIP:
                    continue
                for n, line in enumerate(Path(p).read_text(encoding="utf-8").splitlines(), 1):
                    if LANCE_REF.search(line):
                        errs.append(f"{rel}:{n} references the Lance port (9101 / swfs-lance) that D-SWFS-LANCE-OFF closes")
    return errs


def find_chart(root, ver):
    env = os.environ.get("SEAWEEDFS_CHART")
    if env:
        return env if Path(env).exists() else None
    for base in (root, *root.parents[:3]):
        for pat in (".review/charts/seaweedfs", f"narwhal-airgap-bundle-*/charts/seaweedfs-{ver}.tgz"):
            hits = sorted(glob.glob(str(base / pat)))
            if hits:
                return hits[0]
    return None


def helm_render(chart, vals):
    with tempfile.NamedTemporaryFile("w", suffix=".yaml") as f:
        yaml.safe_dump(vals, f)
        f.flush()
        return subprocess.check_output(["helm", "template", "seaweedfs", chart, "-n", "storage", "-f", f.name],
                                       text=True)


def render_errors(chart, label, vals):
    errs = []
    out = helm_render(chart, vals)
    if "-port.lance=0" not in out:
        errs.append(f"{label}: rendered s3 Deployment lacks -port.lance=0")
    for n, line in enumerate(out.splitlines(), 1):
        if LANCE_REF.search(line):
            errs.append(f"{label}: rendered manifest still has {line.strip()!r} (line {n})")
    return errs


def render_all(t, chart):
    errs = []
    app = app_values(t["app"])
    errs += render_errors(chart, "seaweedfs.yaml render", app)
    bv = boot_values(t["boot"])
    if bv is not None:
        # 08-4 enables the components with --set (not in the heredoc); s3.enabled is what gates the listener
        errs += render_errors(chart, "08-4 heredoc render", dict(bv, s3=dict(bv["s3"], enabled=True)))
    control = dict(app, s3=dict(app["s3"], lancePort=9101))
    ctl = helm_render(chart, control)
    if "-port.lance=9101" not in ctl or "swfs-lance" not in ctl:
        errs.append("control render with lancePort 9101 shows no listener: the chart no longer honours s3.lancePort")
    return errs


def mutations():
    return [
        ("lancePort removed (chart default 9101 returns)", "app", "          lancePort: 0\n", ""),
        ("lancePort set to 9101", "app", "          lancePort: 0\n", "          lancePort: 9101\n"),
        ("lancePort as string", "app", "          lancePort: 0\n", '          lancePort: "0"\n'),
        ("lancePort false", "app", "          lancePort: 0\n", "          lancePort: false\n"),
        ("bootstrap lancePort removed", "boot", "  lancePort: 0\n", ""),
        ("bootstrap lancePort 9101", "boot", "  lancePort: 0\n", "  lancePort: 9101\n"),
        ("bootstrap --set reopens lance", "boot", "--set s3.enabled=true \\\n", "--set s3.enabled=true \\\n    --set s3.lancePort=9101 \\\n"),
        ("lance ingress enabled", "app", "          lancePort: 0\n", "          lancePort: 0\n          lanceIngress:\n            enabled: true\n"),
        ("worker enabled", "app", "          lancePort: 0\n", "          lancePort: 0\n        worker:\n          enabled: true\n"),
        ("chart pins diverge", "boot", "--version 4.58.0 ", "--version 4.57.0 "),
        ("R494 wiring dropped", "reg", "check-seaweedfs-lance-off.py --mutation-verify", "check-seaweedfs-lance-off.py"),
    ]


def main():
    t = {k: (ROOT / p).read_text(encoding="utf-8") for k, p in FILES.items()}
    errs = static_errors(t)
    if errs:
        print("\n".join(f"ERROR: {e}" for e in errs))
        return 1
    ver = re.search(r"^\s*targetRevision:\s*(\S+)\s*$", t["app"], re.M).group(1)
    chart = find_chart(ROOT, ver)
    rendered = False
    if chart:
        errs = render_all(t, chart)
        if errs:
            print("\n".join(f"ERROR: {e}" for e in errs))
            return 1
        rendered = True
    if "--mutation-verify" in sys.argv:
        for name, key, old, new in mutations():
            if t[key].count(old) < 1:
                print(f"FAIL: mutation anchor missing: {name}")
                return 1
            if not static_errors(dict(t, **{key: t[key].replace(old, new, 1)})):
                print(f"FAIL: mutation not rejected: {name}")
                return 1
        # a consumer of the port elsewhere in the tree is rejected
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "gitops/resources").mkdir(parents=True)
            (Path(d) / "gitops/resources/x.yaml").write_text("ports:\n- port: 9101\n")
            if not any("references the Lance port" in e for e in static_errors(t, Path(d))):
                print("FAIL: mutation not rejected: stray 9101 consumer")
                return 1
        print(f"mutations: {len(mutations()) + 1} rejected")
    print("PASS: R494 seaweedfs s3 Lance listener off"
          + ("" if rendered else " (offline helm render SKIPPED: no seaweedfs chart copy)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
