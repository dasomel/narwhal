#!/usr/bin/env python3
"""R495: follow-ups of the kube-vip / MetalLB / Gateway API bundle (#1039, source review of #1036).

1. MetalLB runs with frrk8s.enabled=false (GitOps Application and 08-1 bootstrap). Rendering chart 0.16.2 that way
   references no frr-k8s or frr image (measured with helm template), so no inventory may carry one: an unused
   image is dead weight and CVE surface. images.txt, image-digests.tsv and component-licenses.tsv are checked.
2. The kube-vip manifest generators (02-init-cluster.sh, 02-join-control-plane.sh) set no vip_leaderelect<x>duration
   env: kube-vip v1.3.2 (and v1.1.2) read vip_leaseduration / vip_renewdeadline / vip_retryperiod only, so those
   names were silent no-ops whose 30/20/5 values never applied (effective 15/10/2). vip_leaderelection stays.
3. Row order: manual-chart-sources.tsv data rows, and the leading helm/ run of component-licenses.tsv, are sorted.
4. The in-place rollout runbook in docs/vagrant/operations.md keeps its "not verified on multi-node" disclaimer.
5. NOTICE's GPL-2.0 section (to the next line indented 0-2 spaces, blank lines included; names case-folded, SPDX
   suffixes dropped, any line that is neither a component list nor prose ending in '.' is an error) names only
   components that component-licenses.tsv carries with a GPL-2.0 SPDX (FRR stayed listed after its images were
   removed, #1054).
6. R495 is wired into regression-check-kakao.sh with --mutation-verify.
--mutation-verify proves each rule fires. Run from the repo root."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
FILES = {
    "images": "scripts/airgap/images.txt",
    "digests": "scripts/airgap/lib/image-digests.tsv",
    "lic": "scripts/airgap/lib/component-licenses.tsv",
    "manual": "scripts/airgap/lib/manual-chart-sources.tsv",
    "app": "gitops/charts/narwhal-apps/templates/metallb.yaml",
    "boot": "scripts/cluster/08-1-networking.sh",
    "init": "scripts/cluster/02-init-cluster.sh",
    "join": "scripts/cluster/02-join-control-plane.sh",
    "ops": "docs/vagrant/operations.md",
    "reg": "scripts/test/regression-check-kakao.sh",
    "notice": "NOTICE",
}
FRR_REF = re.compile(r"metallb/frr-k8s|frrouting/frr")
GPL_HEADER = re.compile(r"^  GPL-2\.0[ \t]*$")
SECTION_END = re.compile(r"^ {0,2}\S")
COMPONENT = re.compile(r"^[a-z0-9._-]+$")
PROSE = re.compile(r"^\S+( \S+)+\.$")
BAD_ENV = re.compile(r"vip_leaderelect(?!ion\b)\w*")


def rows(text):
    return [ln for ln in text.splitlines() if ln and not ln.startswith("#")]


def sorted_errors(label, keys):
    return [f"{label}: '{b}' sorts before '{a}' but follows it" for a, b in zip(keys, keys[1:]) if b < a]


def notice_gpl_components(notice):
    """Components named in NOTICE's '  GPL-2.0' section. The section runs to the next line indented 0-2 spaces
    (the next license header or body paragraph); blank lines inside it do not end it. Every non-blank line must be
    a component line (names split on commas, case folded, '(SPDX)' suffixes dropped) or prose of 2+ words ending in
    '.'; anything else is an error, so an unparseable line cannot hide a component."""
    lines = notice.splitlines()
    start = next((i for i, ln in enumerate(lines) if GPL_HEADER.match(ln)), None)
    if start is None:
        return [], ["NOTICE must keep a '  GPL-2.0' section"]
    names, errs = [], []
    for ln in lines[start + 1:]:
        if not ln.strip():
            continue
        if SECTION_END.match(ln):
            break
        s = ln.strip()
        if PROSE.match(s):
            continue
        parts = [x.strip() for x in re.sub(r"\([^)]*\)", "", s).lower().split(",")]
        if all(COMPONENT.match(x) for x in parts):
            names += parts
        else:
            errs.append(f"NOTICE GPL-2.0 section has a line that is neither a component list nor prose ending in '.': {s!r}")
    if not names:
        errs.append("NOTICE GPL-2.0 section names no component")
    return names, errs


def static_errors(t):
    errs = []
    if not re.search(r"frrk8s:\s*\n\s*enabled:\s*false", t["app"]):
        errs.append("metallb GitOps Application must set frrk8s.enabled: false (the premise for no frr image)")
    if "--set frrk8s.enabled=false" not in t["boot"]:
        errs.append("08-1 must pass --set frrk8s.enabled=false (the premise for no frr image)")
    for key in ("images", "digests", "lic"):
        for ln in t[key].splitlines():
            if FRR_REF.search(ln):
                errs.append(f"{FILES[key]} lists an unused frr image while frrk8s is disabled: {ln.split(chr(9))[0]}")
    spdx = {}
    for r in rows(t["lic"]):
        c = r.split("\t")
        spdx.setdefault(c[0].rsplit("/", 1)[-1], []).append(c[2])
    names, section_errs = notice_gpl_components(t["notice"])
    errs += section_errs
    for name in names:
        if name not in spdx:
            errs.append(f"NOTICE lists GPL-2.0 component '{name}' that {FILES['lic']} does not carry")
        elif not all(s.startswith("GPL-2.0") for s in spdx[name]):
            errs.append(f"NOTICE lists '{name}' as GPL-2.0 but {FILES['lic']} carries it as {sorted(set(spdx[name]))}")
    for key in ("init", "join"):
        for m in BAD_ENV.finditer(t[key]):
            errs.append(f"{FILES[key]} sets {m.group(0)}, which kube-vip does not read")
        if "name: vip_leaderelection\n" not in t[key]:
            errs.append(f"{FILES[key]} must keep vip_leaderelection")
    errs += sorted_errors(FILES["manual"], [r.split("\t")[0] for r in rows(t["manual"])])
    run = []
    for r in rows(t["lic"]):
        k = r.split("\t")[0]
        if k.startswith("helm/"):
            run.append(k)
        elif run:
            break
    errs += sorted_errors(FILES["lic"] + " leading helm/ run", run)
    if "검증되지 않았습니다" not in t["ops"] or "plndr-cp-lock" not in t["ops"]:
        errs.append("operations.md rollout runbook must keep the not-verified disclaimer and the plndr-cp-lock concern")
    if "check R495 " not in t["reg"] or "check-kube-vip-followups.py --mutation-verify" not in t["reg"]:
        errs.append("regression-check-kakao.sh must wire R495 with check-kube-vip-followups.py --mutation-verify")
    return errs


def mutations():
    return [
        ("frr-k8s image back in images.txt", "images", "quay.io/metallb/speaker", "quay.io/metallb/frr-k8s:v0.0.27\nquay.io/metallb/speaker"),
        ("frr image back in digests", "digests", "quay.io/metallb/speaker", "quay.io/frrouting/frr:10.4.3\tsha256:00\tx\tx\nquay.io/metallb/speaker"),
        ("frr-k8s license row back", "lic", "quay.io/metallb/speaker", "quay.io/metallb/frr-k8s\tmetallb/frr-k8s\tApache-2.0\t\nquay.io/metallb/speaker"),
        ("frrk8s enabled in GitOps", "app", "enabled: false", "enabled: true"),
        ("frrk8s enabled in bootstrap", "boot", "--set frrk8s.enabled=false", "--set frrk8s.enabled=true"),
        ("no-op env back in init", "init", "    - name: vip_leaderelection\n", "    - name: vip_leaderelectaliveduration\n      value: \"30\"\n    - name: vip_leaderelection\n"),
        ("no-op env back in join", "join", "    - name: vip_leaderelection\n", "    - name: vip_leaderelectretryduration\n      value: \"5\"\n    - name: vip_leaderelection\n"),
        ("vip_leaderelection dropped in init", "init", "name: vip_leaderelection\n", "name: vip_leaderelectionx\n"),
        ("manual-chart-sources unsorted", "manual", "cloudnative-pg\t", "zzz\t"),
        ("licenses helm run unsorted", "lic", "helm/cloudnative-pg@", "helm/zzz@"),
        ("disclaimer dropped", "ops", "검증되지 않았습니다", "검증되었습니다"),
        ("R495 wiring dropped", "reg", "check-kube-vip-followups.py --mutation-verify", "check-kube-vip-followups.py"),
    ]


def notice_mutations():
    """(name, old, new, expected error substring) over NOTICE; each must be rejected for that reason."""
    b = "    busybox\n"
    miss = "does not carry"
    return [
        ("FRR back on the GPL line", b, "    busybox, frr\n", miss),
        ("FRR on a second line", b, b + "    frr\n", miss),
        ("FRR uppercase on a second line", b, b + "    FRR\n", miss),
        ("FRR with an SPDX suffix on a second line", b, b + "    frr (GPL-2.0-or-later)\n", miss),
        ("FRR comma without a space on a second line", b, b + "    busybox,frr\n", miss),
        ("FRR after a blank line inside the section", b + "    Distribution", b + "\n    frr\n    Distribution", miss),
        ("tab-indented FRR line", b, b + "\tfrr\n", miss),
        ("non-GPL component in the GPL section", b, "    busybox, grafana\n", "carries it as"),
        ("unparseable line cannot hide a component", b, b + "    frr and friends\n", "neither a component list nor prose"),
        ("GPL section removed", "  GPL-2.0\n" + b, "", "must keep a '  GPL-2.0' section"),
        ("GPL section emptied", b, "", "names no component"),
    ]


def main():
    t = {k: (ROOT / v).read_text() for k, v in FILES.items()}
    errs = static_errors(t)
    if errs:
        print("\n".join(f"ERROR: {e}" for e in errs))
        return 1
    if "--mutation-verify" in sys.argv:
        for name, key, old, new in mutations():
            if old not in t[key]:
                print(f"FAIL: mutation anchor missing: {name}")
                return 1
            if not static_errors({**t, key: t[key].replace(old, new, 1)}):
                print(f"FAIL: mutation not rejected: {name}")
                return 1
        for name, old, new, reason in notice_mutations():
            if old not in t["notice"]:
                print(f"FAIL: mutation anchor missing: {name}")
                return 1
            got = static_errors({**t, "notice": t["notice"].replace(old, new, 1)})
            if not any(reason in e for e in got):
                print(f"FAIL: mutation not rejected for '{reason}': {name} -> {got}")
                return 1
        print(f"mutations: {len(mutations()) + len(notice_mutations())} rejected")
    print("PASS: R495 kube-vip/MetalLB follow-ups (no unused frr image, NOTICE GPL list matches licenses, no no-op vip_leaderelect env, sorted rows, runbook disclaimer)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
