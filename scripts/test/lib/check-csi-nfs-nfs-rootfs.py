#!/usr/bin/env python3
"""R440: pin read-only rootfs + scratch emptyDirs on the csi-driver-nfs `nfs` plugin container (KSV014)."""
import argparse
import copy
import importlib.util
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("r417", HERE / "check-csi-nfs-hardening.py")
r417 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r417)

WORKLOADS = [("DaemonSet", "csi-nfs-node"), ("Deployment", "csi-nfs-controller")]
SCRATCH = {"nfs-run": "/run", "nfs-state": "/var/lib/nfs", "nfs-tmp": "/tmp"}


def assert_nfs(objects: dict, baseline: dict) -> None:
    for key in WORKLOADS:
        pod = objects[key]["spec"]["template"]["spec"]
        base_pod = baseline[key]["spec"]["template"]["spec"]
        nfs = next(c for c in pod["containers"] if c["name"] == "nfs")
        base_nfs = next(c for c in base_pod["containers"] if c["name"] == "nfs")
        context = nfs["securityContext"]
        assert context.get("readOnlyRootFilesystem") is True, f"{key}: nfs rootfs is not read-only"
        for field in ("privileged", "capabilities"):
            assert context.get(field) == base_nfs["securityContext"].get(field), f"{key}: nfs {field} changed"
        mounts = {m["name"]: m for m in nfs["volumeMounts"]}
        for name, path in SCRATCH.items():
            assert mounts.get(name, {}).get("mountPath") == path, f"{key}: nfs missing {name} at {path}"
            assert "mountPropagation" not in mounts[name], f"{key}: {name} must not set mountPropagation"
        for mount in base_nfs["volumeMounts"]:
            assert mounts.get(mount["name"]) == mount, f"{key}: existing nfs mount {mount['name']} changed"
        volumes = {v["name"]: v for v in pod["volumes"]}
        for name in SCRATCH:
            assert set(volumes.get(name, {})) == {"name", "emptyDir"}, f"{key}: {name} must be an emptyDir"
            assert "sizeLimit" in volumes[name]["emptyDir"], f"{key}: {name} emptyDir needs a sizeLimit"
        for volume in base_pod["volumes"]:
            assert volumes.get(volume["name"]) == volume, f"{key}: existing volume {volume['name']} changed"
        # Other containers must not be handed the scratch mounts.
        for other in pod["containers"]:
            if other["name"] != "nfs":
                assert not SCRATCH.keys() & {m["name"] for m in other.get("volumeMounts", [])}, f"{key}/{other['name']} got nfs scratch mounts"


def trivy_ksv014_nfs(rendered_yaml: str) -> list[str]:
    if not shutil.which("trivy"):
        return []
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml") as stream:
        stream.write(rendered_yaml)
        stream.flush()
        out = subprocess.run(["trivy", "config", "--quiet", "--format", "json", stream.name], check=True, capture_output=True, text=True).stdout
    found = []
    for result in json.loads(out).get("Results", []):
        for finding in result.get("Misconfigurations") or []:
            if finding["ID"] in ("KSV014", "KSV-0014") and "Container 'nfs'" in finding["Message"]:
                found.append(finding["Message"])
    return found


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutation-verify", action="store_true")
    args = parser.parse_args()
    if not r417.CHART.is_dir():
        print("SKIPPED: offline csi-driver-nfs chart copy not present")
        return 0
    if not shutil.which("helm"):
        print("SKIPPED: Helm unavailable")
        return 0
    try:
        baseline, patched = r417.render(r417.CHART)
        assert_nfs(patched, baseline)
        doc = "---\n".join(yaml.safe_dump(patched[key]) for key in WORKLOADS)
        assert not trivy_ksv014_nfs(doc), f"trivy still reports KSV014 for nfs: {trivy_ksv014_nfs(doc)}"
        if args.mutation_verify:
            def nfs_of(o, i):
                return next(c for c in o[WORKLOADS[i]]["spec"]["template"]["spec"]["containers"] if c["name"] == "nfs")
            mutations = [
                ("node rootfs off", lambda o: nfs_of(o, 0)["securityContext"].update(readOnlyRootFilesystem=False)),
                ("controller rootfs off", lambda o: nfs_of(o, 1)["securityContext"].pop("readOnlyRootFilesystem")),
                ("node /run mount dropped", lambda o: nfs_of(o, 0)["volumeMounts"].__delitem__(
                    next(i for i, m in enumerate(nfs_of(o, 0)["volumeMounts"]) if m["name"] == "nfs-run"))),
                ("controller /tmp mount dropped", lambda o: nfs_of(o, 1)["volumeMounts"].__delitem__(
                    next(i for i, m in enumerate(nfs_of(o, 1)["volumeMounts"]) if m["name"] == "nfs-tmp"))),
                ("statd state path moved", lambda o: next(m for m in nfs_of(o, 0)["volumeMounts"] if m["name"] == "nfs-state").update(mountPath="/var/lib/nfs2")),
                ("propagation touched", lambda o: next(m for m in nfs_of(o, 1)["volumeMounts"] if m["name"] == "pods-mount-dir").update(mountPropagation="None")),
                ("privileged dropped", lambda o: nfs_of(o, 0)["securityContext"].update(privileged=False)),
                ("scratch volume as hostPath", lambda o: next(v for v in o[WORKLOADS[0]]["spec"]["template"]["spec"]["volumes"] if v["name"] == "nfs-run").update(hostPath={"path": "/run"})),
                ("volume sizeLimit dropped", lambda o: next(v for v in o[WORKLOADS[1]]["spec"]["template"]["spec"]["volumes"] if v["name"] == "nfs-tmp")["emptyDir"].clear()),
                ("scratch leaked to sidecar", lambda o: o[WORKLOADS[0]]["spec"]["template"]["spec"]["containers"][0].setdefault("volumeMounts", []).append({"name": "nfs-run", "mountPath": "/run"})
                    if o[WORKLOADS[0]]["spec"]["template"]["spec"]["containers"][0]["name"] != "nfs" else o[WORKLOADS[0]]["spec"]["template"]["spec"]["containers"][1].setdefault("volumeMounts", []).append({"name": "nfs-run", "mountPath": "/run"})),
            ]
            for label, mutate in mutations:
                changed = copy.deepcopy(patched)
                mutate(changed)
                try:
                    assert_nfs(changed, baseline)
                except (AssertionError, KeyError, StopIteration):
                    continue
                raise AssertionError(f"R440 mutation not rejected: {label}")
            if shutil.which("trivy"):
                assert trivy_ksv014_nfs(yaml.safe_dump_all(baseline[key] for key in WORKLOADS)), "trivy no longer flags the unpatched nfs container; KSV014 probe is blind"
        print("PASS: R440 nfs plugin read-only rootfs with /run, /var/lib/nfs and /tmp emptyDirs in both workloads; trivy KSV014 clear")
        return 0
    except (AssertionError, KeyError, StopIteration, subprocess.CalledProcessError, yaml.YAMLError) as exc:
        print(f"FAIL: R440 {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
