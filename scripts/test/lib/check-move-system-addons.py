#!/usr/bin/env python3
"""R441 (D-NSA-112-CSR-NS, D-NSA-112-MS-NS): metrics-server and kubelet-csr-approver leave kube-system.

NSA 1.12 (KSV037) flags every workload and Service in kube-system. Verifies:
1. GitOps Application, bootstrap installer, serving-TLS rollout and verify-cluster all use platform-system
   for kubelet-csr-approver (destination, Role/RoleBinding, subjects, mesh opt-out label).
2. 04-addons.sh rewrites the checksum-pinned upstream metrics-server manifest (yq filter run on a fixture
   shaped like upstream): everything namespaced moves, the auth-reader RoleBinding stays in kube-system
   with a platform-system subject, the APIService service ref moves; the patch targets platform-system.
3. scripts/ops/move-system-addons.sh against a stateful kubectl stub: dry-run mutates nothing, --apply
   moves both components in the documented order (APIService flips only after the new stack exists, never
   two approvers, old objects deleted, nothing left behind), is idempotent on re-run, refuses while the Argo
   CD Application still targets the old namespace, and --rollback restores kube-system.
4. R441 is registered in scripts/test/regression-check-kakao.sh with --mutation-verify.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from hang_timeout import HANG_TIMEOUT, SUCCESS_WAIT
from mutation_runner import Failed, run_cases, write_exe

ROOT = Path(__file__).resolve().parents[3]
PATHS = {
    "tpl": "gitops/charts/narwhal-apps/templates/kubelet-csr-approver.yaml",
    "install": "scripts/cluster/install-kubelet-csr-approver.sh",
    "serving": "scripts/ops/apply-kubelet-serving-tls.sh",
    "verify": "scripts/test/verify-cluster.sh",
    "addons": "scripts/cluster/04-addons.sh",
    "move": "scripts/ops/move-system-addons.sh",
    "reg": "scripts/test/regression-check-kakao.sh",
}

UPSTREAM_FIXTURE = """\
apiVersion: v1
kind: ServiceAccount
metadata: {name: metrics-server, namespace: kube-system}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: system:metrics-server}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: metrics-server-auth-reader, namespace: kube-system}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: extension-apiserver-authentication-reader}
subjects: [{kind: ServiceAccount, name: metrics-server, namespace: kube-system}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: "metrics-server:system:auth-delegator"}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: "system:auth-delegator"}
subjects: [{kind: ServiceAccount, name: metrics-server, namespace: kube-system}]
---
apiVersion: v1
kind: Service
metadata: {name: metrics-server, namespace: kube-system}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: metrics-server, namespace: kube-system}
---
apiVersion: apiregistration.k8s.io/v1
kind: APIService
metadata: {name: v1beta1.metrics.k8s.io}
spec: {service: {name: metrics-server, namespace: kube-system}}
"""


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def check_static(t: dict[str, str]) -> list[str]:
    errs: list[str] = []
    tpl = t["tpl"]
    if "namespace: kube-system" in tpl:
        errs.append("kubelet-csr-approver.yaml still references namespace: kube-system")
    if len(re.findall(r"namespace: platform-system", tpl)) != 5:
        errs.append("kubelet-csr-approver.yaml needs 5 platform-system refs (2 subjects, Role, RoleBinding, destination)")
    if not re.search(r"podLabels:\n\s+istio\.io/dataplane-mode: none", tpl):
        errs.append("kubelet-csr-approver.yaml must opt the approver pod out of the ambient mesh")
    if "--namespace platform-system" not in t["install"] or "--namespace kube-system" in t["install"]:
        errs.append("install-kubelet-csr-approver.sh must render with --namespace platform-system")
    if "kubectl create namespace platform-system" not in t["install"] or \
            t["install"].index("kubectl create namespace platform-system") > t["install"].index("kubectl apply --server-side"):
        errs.append("install-kubelet-csr-approver.sh must create platform-system before applying")
    if "-n kube-system" in t["install"]:
        errs.append("install-kubelet-csr-approver.sh still waits in kube-system")
    if len(re.findall(r"kube -n platform-system (rollout status|get) deploy(/| )kubelet-csr-approver", t["serving"])) != 2 \
            or re.search(r"-n kube-system \S+ deploy/?\s?kubelet-csr-approver", t["serving"]):
        errs.append("apply-kubelet-serving-tls.sh must read the approver in platform-system")
    if 'check_ready "deployment" "platform-system" "metrics-server"' not in t["verify"]:
        errs.append("verify-cluster.sh must check metrics-server in platform-system")
    a = t["addons"]
    for needle in (
        "kubectl create namespace platform-system --dry-run=client -o yaml | kubectl apply -f -",
        "kubectl patch deployment metrics-server -n platform-system --type='json'",
        "kubectl rollout status deployment/metrics-server -n platform-system",
        '"path": "/spec/template/metadata/labels/istio.io~1dataplane-mode", "value": "none"',
    ):
        if needle not in a:
            errs.append(f"04-addons.sh missing: {needle}")
    if "-n kube-system" in a.split("# Metrics Server")[1].split("# CSI Driver NFS")[0].replace(
            "kubectl get deployment metrics-server -n kube-system", ""):
        errs.append("04-addons.sh metrics-server section still uses -n kube-system")
    if 'kubectl apply -f "$(manifest metrics-server.yaml)"' in a:
        errs.append("04-addons.sh applies the upstream metrics-server manifest verbatim")
    guard = a.split("# Metrics Server")[1]
    if "kubectl get deployment metrics-server -n kube-system" not in guard or "scripts/ops/move-system-addons.sh" not in guard \
            or guard.index("kubectl get deployment metrics-server -n kube-system") > guard.index("kubectl apply -f -"):
        errs.append("04-addons.sh must refuse (pointing to move-system-addons.sh) when a kube-system metrics-server exists, before applying")
    errs += check_yq_filter(a)
    if "check R441 " not in t["reg"] or "check-move-system-addons.py --mutation-verify" not in t["reg"]:
        errs.append("regression-check-kakao.sh missing R441 wiring")
    return errs


def check_yq_filter(addons: str) -> list[str]:
    match = re.search(r"\n(yq '.*?') \\\n", addons, re.S)
    if not match:
        return ["04-addons.sh has no yq rewrite of the metrics-server manifest"]
    script = match.group(1)
    proc = subprocess.run(["bash", "-c", script + " \"$F\""], text=True, capture_output=True,
                          env={**os.environ, "F": "/dev/stdin"}, input=UPSTREAM_FIXTURE)
    if proc.returncode:
        return [f"yq filter failed: {proc.stderr.strip()}"]
    docs = {}
    out = subprocess.run(["yq", "-o=json", "-I=0", "."], text=True, capture_output=True, input=proc.stdout)
    for line in out.stdout.splitlines():
        doc = json.loads(line)
        docs[(doc["kind"], doc["metadata"]["name"])] = doc
    errs = []
    for key, doc in docs.items():
        ns = doc["metadata"].get("namespace")
        want = "kube-system" if key == ("RoleBinding", "metrics-server-auth-reader") else "platform-system"
        if key[0] != "ClusterRole" and key[0] != "ClusterRoleBinding" and key[0] != "APIService" and ns != want:
            errs.append(f"{key} namespace {ns}, want {want}")
        for subject in doc.get("subjects", []):
            if subject["namespace"] != "platform-system":
                errs.append(f"{key} subject namespace {subject['namespace']}")
    if docs[("APIService", "v1beta1.metrics.k8s.io")]["spec"]["service"]["namespace"] != "platform-system":
        errs.append("APIService service ref not moved")
    if len(docs) != 7:
        errs.append(f"yq filter changed the object count: {len(docs)}")
    return errs


STUB = r'''#!/usr/bin/env python3
import json, os, sys
state_path, log_path = os.environ["STUB_STATE"], os.environ["STUB_LOG"]
KINDS = {"deployment": "Deployment", "deployments": "Deployment", "service": "Service", "services": "Service",
         "serviceaccount": "ServiceAccount", "serviceaccounts": "ServiceAccount", "role": "Role", "roles": "Role",
         "rolebinding": "RoleBinding", "rolebindings": "RoleBinding", "clusterrolebinding": "ClusterRoleBinding",
         "apiservice": "APIService", "namespace": "Namespace", "application": "Application",
         "pods": "Pod", "replicasets": "ReplicaSet", "endpoints": "Endpoints"}
CLUSTER = {"ClusterRoleBinding", "APIService", "Namespace"}
state = json.load(open(state_path))
args = [a for a in sys.argv[1:] if not a.startswith(("--request-timeout", "--kubeconfig"))]
if "--kubeconfig" in sys.argv:
    args = [a for a in args if a != sys.argv[sys.argv.index("--kubeconfig") + 1]]
log = {"args": args}
ns = None
if "-n" in args:
    i = args.index("-n"); ns = args[i + 1]; del args[i:i + 2]
for flag in ("-l", "-o"):
    if flag in args:
        i = args.index(flag); del args[i:i + 2]
pos = [a for a in args if not a.startswith("-")]
def key(kind, name, namespace): return f"{kind}|{'' if kind in CLUSTER else namespace}|{name}"
def save():
    json.dump(state, open(state_path, "w"))
def merge(dst, patch):
    for k, v in patch.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict): merge(dst[k], v)
        else: dst[k] = v
verb = pos[0]
pods = {}
for o in state.values():
    if o["kind"] == "Pod":
        pns = o["metadata"].get("namespace") or ""
        pods[pns] = pods.get(pns, 0) + 1
open(log_path, "a").write(json.dumps({"verb": verb, "ns": ns, "args": sys.argv[1:], "pods": pods}) + "\n")
if verb == "get":
    kinds = [KINDS[k] for k in pos[1].split(",")]
    if len(pos) > 2:
        obj = state.get(key(kinds[0], pos[2], ns))
        if obj is None: sys.exit(1)
        print(json.dumps(obj))
    else:
        items = [o for o in state.values() if o["kind"] in kinds and o["metadata"].get("namespace") == ns]
        if "Pod" in kinds:
            # Pods of a Deployment scaled to 0 or deleted terminate asynchronously; wait_gone observes the drain.
            live_deps = {o["metadata"]["name"] for o in state.values()
                         if o["kind"] == "Deployment" and o["metadata"].get("namespace") == ns
                         and o.get("spec", {}).get("replicas", 1) > 0}
            gone = [k for k, o in state.items()
                    if o["kind"] == "Pod" and o["metadata"].get("namespace") == ns
                    and not any(o["metadata"]["name"].startswith(d + "-") for d in live_deps)]
            if gone:
                for k in gone:
                    del state[k]
                save()
        print(json.dumps({"items": items}))
elif verb == "apply":
    if os.environ.get("STUB_CRASH_ON_APPLY") and "--dry-run=server" not in args:
        sys.exit("stub: simulated crash")
    obj = json.load(open(args[args.index("-f") + 1]))
    if "--dry-run=server" not in args:
        state[key(obj["kind"], obj["metadata"]["name"], obj["metadata"].get("namespace"))] = obj; save()
elif verb == "patch":
    kind = KINDS[pos[1]]
    obj = state[key(kind, pos[2], ns)]
    merge(obj, json.loads(args[args.index("-p") + 1])); save()
elif verb == "delete":
    state.pop(key(KINDS[pos[1]], pos[2], ns), None); save()
elif verb == "annotate":
    annotations = state[key("Deployment", pos[2], ns)]["metadata"]["annotations"]
    annotations.pop(pos[3].rstrip("-"), None); save()
elif verb == "scale":
    if os.environ.get("STUB_CRASH_ON_SCALE") and "--replicas=0" in args:
        sys.exit("stub: simulated crash")
    state[key("Deployment", pos[1].split("/")[1], ns)]["spec"]["replicas"] = int(
        [a for a in args if a.startswith("--replicas=")][0].split("=")[1])
    save()
elif verb == "create":
    state[key("Namespace", pos[2], None)] = {"kind": "Namespace", "metadata": {"name": pos[2]}}; save()
elif verb in ("wait", "rollout", "top"):
    pass
else:
    sys.exit(f"stub: unsupported {args}")
'''


def meta(kind, name, ns=None, **extra):
    m = {"name": name, "uid": f"uid-{name}", "resourceVersion": "7", "creationTimestamp": "x",
         "managedFields": [], "annotations": {"kubectl.kubernetes.io/last-applied-configuration": "{}",
                                              "argocd.argoproj.io/tracking-id": f"a:{kind}:{ns}/{name}"}}
    if ns:
        m["namespace"] = ns
    m.update(extra)
    return m


def initial_state(app_ns="platform-system"):
    objs = []
    for name, sel in (("metrics-server", "k8s-app"), ("kubelet-csr-approver", "app.kubernetes.io/name")):
        objs.append({"kind": "ServiceAccount", "metadata": meta("ServiceAccount", name, "kube-system")})
        objs.append({"kind": "Service", "metadata": meta("Service", name, "kube-system"),
                     "spec": {"clusterIP": "10.0.0.9", "clusterIPs": ["10.0.0.9"], "ports": [{"port": 443}]}})
        objs.append({"kind": "Deployment", "metadata": meta("Deployment", name, "kube-system"),
                     "spec": {"replicas": 2 if name == "kubelet-csr-approver" else 1,
                              "template": {"metadata": {"labels": {sel: name}},
                                           "spec": {"containers": [{"name": name, "args": ["--kubelet-insecure-tls"]}]}}},
                     "status": {"readyReplicas": 1}})
    objs += [
        {"kind": "Role", "metadata": meta("Role", "kubelet-csr-approver", "kube-system"), "rules": [{"resources": ["leases"]}]},
        {"kind": "RoleBinding", "metadata": meta("RoleBinding", "kubelet-csr-approver", "kube-system"),
         "subjects": [{"kind": "ServiceAccount", "name": "kubelet-csr-approver", "namespace": "kube-system"}]},
        {"kind": "RoleBinding", "metadata": meta("RoleBinding", "metrics-server-auth-reader", "kube-system"),
         "subjects": [{"kind": "ServiceAccount", "name": "metrics-server", "namespace": "kube-system"}]},
        {"kind": "ClusterRoleBinding", "metadata": meta("ClusterRoleBinding", "metrics-server:system:auth-delegator"),
         "subjects": [{"kind": "ServiceAccount", "name": "metrics-server", "namespace": "kube-system"}]},
        {"kind": "ClusterRoleBinding", "metadata": meta("ClusterRoleBinding", "system:metrics-server"),
         "subjects": [{"kind": "ServiceAccount", "name": "metrics-server", "namespace": "kube-system"}]},
        {"kind": "ClusterRoleBinding", "metadata": meta("ClusterRoleBinding", "kubelet-csr-approver"),
         "subjects": [{"kind": "ServiceAccount", "name": "kubelet-csr-approver", "namespace": "kube-system"}]},
        {"kind": "APIService", "metadata": meta("APIService", "v1beta1.metrics.k8s.io"),
         "spec": {"service": {"name": "metrics-server", "namespace": "kube-system", "port": 443}}},
        {"kind": "Namespace", "metadata": {"name": "platform-system"}},
        {"kind": "Namespace", "metadata": {"name": "kube-system"}},
        {"kind": "Application", "metadata": meta("Application", "kubelet-csr-approver", "devtools"),
         "spec": {"destination": {"namespace": app_ns}}},
    ]
    return {f"{o['kind']}|{'' if o['kind'] in ('ClusterRoleBinding', 'APIService', 'Namespace') else o['metadata'].get('namespace')}|{o['metadata']['name']}": o
            for o in objs}


class Sandbox:
    def __init__(self, tmp: Path, script_text: str, wait: str):
        self.wait = wait
        self.tmp = tmp
        (tmp / "bin").mkdir(exist_ok=True)
        stub = tmp / "bin" / "kubectl"
        write_exe(stub, STUB)
        self.script = tmp / "move.sh"
        self.script.write_text(script_text)
        self.state_path, self.log_path = tmp / "state.json", tmp / "log.jsonl"

    def load(self, state):
        self.state_path.write_text(json.dumps(state))
        self.log_path.write_text("")

    @property
    def state(self):
        return json.loads(self.state_path.read_text())

    @property
    def log(self):
        return [json.loads(line) for line in self.log_path.read_text().splitlines()]

    def run(self, *flags, extra_env=None):
        env = {**os.environ, **(extra_env or {}), "PATH": f"{self.tmp / 'bin'}:{os.environ['PATH']}", "STUB_STATE": str(self.state_path),
               "STUB_LOG": str(self.log_path), "MOVE_POLL_SECONDS": "0"}
        return subprocess.run(["bash", str(self.script), *flags, "--timeout", self.wait], text=True, capture_output=True, env=env, timeout=HANG_TIMEOUT)


def names(state, ns):
    return sorted(f"{o['kind']}/{o['metadata']['name']}" for o in state.values() if o["metadata"].get("namespace") == ns)


def index(log, pred):
    for i, entry in enumerate(log):
        if pred(entry):
            return i
    raise AssertionError("expected call not found in kubectl log")


def mutating(entry):
    args = entry["args"]
    return entry["verb"] in ("patch", "delete", "scale", "create", "annotate") or (
        entry["verb"] == "apply" and "--dry-run=server" not in args)


def check_script(script_text: str, wait: str = "3") -> list[str]:
    # wait is the script's --timeout. The real script must pass, so it gets a long one (main). A mutant must fail, and a short
    # one keeps the run short: a slow machine can then only reject a mutant for the wrong reason, never fail the check.
    errs: list[str] = []
    with tempfile.TemporaryDirectory(prefix="r441-") as tmp:
        sb = Sandbox(Path(tmp), script_text, wait)

        def expect(cond, message):
            if not cond:
                errs.append(message)

        # 1. dry-run is the default and mutates nothing.
        sb.load(initial_state())
        before = sb.state
        run = sb.run("--kubeconfig", "/dev/null")
        expect(run.returncode == 0, f"dry-run failed: {run.stderr[-300:]}")
        expect(sb.state == before and not any(mutating(e) for e in sb.log), "dry-run mutated the cluster")

        # 2. --apply moves both components.
        sb.load(initial_state())
        run = sb.run("--apply")
        expect(run.returncode == 0, f"--apply failed: {run.stderr[-300:]}")
        state, log = sb.state, sb.log
        expect(names(state, "kube-system") == ["RoleBinding/metrics-server-auth-reader"],
               f"kube-system not empty after apply: {names(state, 'kube-system')}")
        moved = names(state, "platform-system")
        expect(len(moved) == 8, f"platform-system objects after apply: {moved}")
        ms = state["Deployment|platform-system|metrics-server"]
        expect(ms["spec"]["template"]["metadata"]["labels"].get("istio.io/dataplane-mode") == "none", "metrics-server not mesh opted out")
        expect(ms["spec"]["template"]["spec"]["containers"][0]["args"] == ["--kubelet-insecure-tls"], "live config not preserved")
        expect("clusterIP" not in state["Service|platform-system|metrics-server"]["spec"], "clone kept the old clusterIP")
        expect(not any(k in ms["metadata"] for k in ("uid", "resourceVersion", "managedFields")), "server fields leaked into the clone")
        expect("argocd.argoproj.io/tracking-id" not in ms["metadata"]["annotations"], "stale Argo tracking-id kept")
        appr = state["Deployment|platform-system|kubelet-csr-approver"]
        expect(appr["spec"]["replicas"] == 2, "approver replicas not preserved")
        expect(state["RoleBinding|platform-system|kubelet-csr-approver"]["subjects"][0]["namespace"] == "platform-system", "approver RoleBinding subject")
        expect(state["ClusterRoleBinding||kubelet-csr-approver"]["subjects"] == [{"kind": "ServiceAccount", "name": "kubelet-csr-approver", "namespace": "platform-system"}], "approver ClusterRoleBinding subject")
        for crb in ("metrics-server:system:auth-delegator", "system:metrics-server"):
            expect(state[f"ClusterRoleBinding||{crb}"]["subjects"] == [{"kind": "ServiceAccount", "name": "metrics-server", "namespace": "platform-system"}], f"{crb} subjects")
        expect(state["RoleBinding|kube-system|metrics-server-auth-reader"]["subjects"] == [{"kind": "ServiceAccount", "name": "metrics-server", "namespace": "platform-system"}], "auth-reader subject")
        expect(state["APIService||v1beta1.metrics.k8s.io"]["spec"]["service"]["namespace"] == "platform-system", "APIService not flipped")
        try:
            create_ms = index(log, lambda e: e["verb"] == "apply" and "--dry-run=server" not in e["args"])
            flip = index(log, lambda e: e["verb"] == "patch" and "apiservice" in e["args"])
            rollout = index(log, lambda e: e["verb"] == "rollout" and e["ns"] == "platform-system")
            del_ms = index(log, lambda e: e["verb"] == "delete" and "metrics-server" in e["args"])
            expect(create_ms < rollout < flip < del_ms, "metrics-server order must be create -> Ready -> APIService flip -> delete old")
            scale = index(log, lambda e: e["verb"] == "scale")
            create_appr = next((i for i, e in enumerate(log) if i > scale and e["verb"] == "apply" and "--dry-run=server" not in e["args"]), -1)
            expect(0 <= scale < create_appr, "approver must scale to 0 before the new one is created (never two approvers)")
            expect(index(log, lambda e: e["verb"] == "scale") < index(log, lambda e: e["verb"] == "delete" and "kubelet-csr-approver" in e["args"]), "approver delete after scale")
        except AssertionError as exc:
            errs.append(str(exc))

        # 3. a re-run on the converged state is a no-op.
        converged = sb.state
        sb.log_path.write_text("")
        run = sb.run("--apply")
        expect(run.returncode == 0, f"idempotent re-run failed: {run.stderr[-300:]}")
        expect(sb.state == converged, "re-run changed a converged cluster")
        expect(not any(e["verb"] in ("delete", "scale", "create") or (e["verb"] == "apply" and "--dry-run=server" not in e["args"]) for e in sb.log),
               "re-run created, deleted or scaled objects")

        # 2b. crash between the approver scale-down and the create: the re-run still clones the original replicas.
        sb.load(initial_state())
        run = sb.run("--apply", "--only", "kubelet-csr-approver", extra_env={"STUB_CRASH_ON_APPLY": "1"})
        expect(run.returncode != 0, "simulated crash did not fail the run")
        expect(sb.state["Deployment|kube-system|kubelet-csr-approver"]["spec"]["replicas"] == 0, "crash scenario did not reach the scale-down")
        run = sb.run("--apply", "--only", "kubelet-csr-approver")
        expect(run.returncode == 0, f"re-run after crash failed: {run.stderr[-300:]}")
        after = sb.state.get("Deployment|platform-system|kubelet-csr-approver")
        expect(after is not None and after["spec"]["replicas"] == 2, "re-run after a crash lost the original approver replicas")
        expect("narwhal.io/move-original-replicas" not in (after or {}).get("metadata", {}).get("annotations", {}), "replica annotation leaked into the clone")

        # 2b'. crash after the annotate but before the scale-down: the re-run converges with the original replicas.
        sb.load(initial_state())
        run = sb.run("--apply", "--only", "kubelet-csr-approver", extra_env={"STUB_CRASH_ON_SCALE": "1"})
        expect(run.returncode != 0, "simulated scale crash did not fail the run")
        crashed = sb.state.get("Deployment|kube-system|kubelet-csr-approver", {"spec": {}, "metadata": {"annotations": {}}})
        expect(crashed["spec"].get("replicas") == 2 and crashed["metadata"]["annotations"].get("narwhal.io/move-original-replicas") == "2",
               "annotate-then-crash scenario did not leave the annotation with replicas intact")
        run = sb.run("--apply", "--only", "kubelet-csr-approver")
        expect(run.returncode == 0, f"re-run after annotate crash failed: {run.stderr[-300:]}")
        after = sb.state.get("Deployment|platform-system|kubelet-csr-approver")
        expect(after is not None and after["spec"]["replicas"] == 2, "re-run after annotate crash lost the original approver replicas")

        # 2d. --rollback after a crashed forward run restores the kube-system approver replicas and drops the annotation.
        sb.load(initial_state())
        run = sb.run("--apply", "--only", "kubelet-csr-approver", extra_env={"STUB_CRASH_ON_APPLY": "1"})
        expect(run.returncode != 0, "simulated crash before rollback did not fail the run")
        state = sb.state
        state["Application|devtools|kubelet-csr-approver"]["spec"]["destination"]["namespace"] = "kube-system"
        sb.load(state)
        run = sb.run("--rollback", "--only", "kubelet-csr-approver")
        expect(run.returncode == 0, f"--rollback after a crashed forward run failed: {run.stderr[-300:]}")
        restored = sb.state.get("Deployment|kube-system|kubelet-csr-approver", {"spec": {}, "metadata": {}})
        expect(restored["spec"].get("replicas") == 2, "rollback after a crash left the kube-system approver scaled down")
        expect("narwhal.io/move-original-replicas" not in restored["metadata"].get("annotations", {}), "rollback after a crash leaked the replica annotation")

        # 2e. D-MOVE-RESTORE: both copies exist and the destination carries the replicas annotation (crashed
        # rollback): the source drains to 0 with no pods left BEFORE the destination scales back up.
        sb.load(initial_state())
        state = sb.state
        dst_dep = json.loads(json.dumps(state["Deployment|kube-system|kubelet-csr-approver"]))
        dst_dep["metadata"] = meta("Deployment", "kubelet-csr-approver", "platform-system",
                                   annotations={"narwhal.io/move-original-replicas": "2"})
        dst_dep["spec"]["replicas"] = 0
        state["Deployment|platform-system|kubelet-csr-approver"] = dst_dep
        state["Pod|kube-system|kubelet-csr-approver-0"] = {"kind": "Pod", "metadata": meta("Pod", "kubelet-csr-approver-0", "kube-system")}
        sb.load(state)
        run = sb.run("--apply", "--only", "kubelet-csr-approver")
        expect(run.returncode == 0, f"--apply with both approver copies failed: {run.stderr[-300:]}")
        try:
            src_scale = index(sb.log, lambda e: e["verb"] == "scale" and e["ns"] == "kube-system" and "--replicas=0" in e["args"])
            dst_scale = index(sb.log, lambda e: e["verb"] == "scale" and e["ns"] == "platform-system")
            expect(src_scale < dst_scale, "source approver must scale to 0 before the destination is restored (never two approvers)")
            expect(sb.log[dst_scale]["pods"].get("kube-system", 0) == 0 and "Pod|kube-system|kubelet-csr-approver-0" not in sb.state,
                   "source approver pods must be gone before the destination scales up")
            expect("--replicas=2" in sb.log[dst_scale]["args"], "destination not restored to the annotated replicas")
        except AssertionError as exc:
            errs.append(str(exc))

        # 2c. --only is honored by the final emptiness check: the other component may stay in the source.
        sb.load(initial_state())
        run = sb.run("--apply", "--only", "kubelet-csr-approver")
        expect(run.returncode == 0, f"--only approver failed on a cluster still holding metrics-server in the source: {run.stderr[-300:]}")

        # 4. --apply refuses while Argo CD still targets the old namespace; nothing is touched.
        sb.load(initial_state(app_ns="kube-system"))
        before = sb.state
        run = sb.run("--apply", "--only", "kubelet-csr-approver")
        expect(run.returncode != 0 and "Application" in run.stderr, "--apply must refuse while the Application targets kube-system")
        expect(sb.state == before and not any(mutating(e) for e in sb.log), "refused --apply still mutated the cluster")

        # 5. --rollback restores kube-system.
        sb.state_path.write_text(json.dumps(converged))
        state = converged
        state["Application|devtools|kubelet-csr-approver"]["spec"]["destination"]["namespace"] = "kube-system"
        sb.load(state)
        run = sb.run("--rollback")
        expect(run.returncode == 0, f"--rollback failed: {run.stderr[-300:]}")
        state = sb.state
        expect(names(state, "platform-system") == [], f"platform-system not empty after rollback: {names(state, 'platform-system')}")
        expect(len(names(state, "kube-system")) == 9, f"kube-system after rollback: {names(state, 'kube-system')}")
        expect("istio.io/dataplane-mode" not in state["Deployment|kube-system|metrics-server"]["spec"]["template"]["metadata"]["labels"], "mesh label kept in kube-system")
        expect(state["APIService||v1beta1.metrics.k8s.io"]["spec"]["service"]["namespace"] == "kube-system", "APIService not restored")
        expect(state["ClusterRoleBinding||system:metrics-server"]["subjects"] == [{"kind": "ServiceAccount", "name": "metrics-server", "namespace": "kube-system"}], "rollback subjects")
    return errs


SCRIPT_MUTATIONS = [
    ("default flipped to execute", "execute=false only=all", "execute=true only=all"),
    ("approver scale-down dropped", '  act kube -n "$src" scale deployment/kubelet-csr-approver --replicas=0\n', ""),
    ("APIService flip dropped", '  act kube patch apiservice "$apis" --type=merge -p "{\\"spec\\":{\\"service\\":{\\"namespace\\":\\"$dst\\"}}}"\n', ""),
    ("Argo destination guard dropped", "  approver_destination_ok\n", ""),
    ("mesh opt-out dropped", '.spec.template.metadata.labels["istio.io/dataplane-mode"] = "none"', '.spec.template.metadata.labels["istio.io/dataplane-mode"] = "ambient"'),
    ("old clusterIP kept", "del(.spec.clusterIP, .spec.clusterIPs)", "."),
    ("old stack never deleted", 'for kind in deployment service serviceaccount; do delete_old "$kind" metrics-server; done', "true"),
    ("auth-reader old subject never removed", "set_subjects rolebinding metrics-server-auth-reader kube-system metrics-server narrow\n", ""),
    ("original replicas annotation never recorded", '    if [[ -z "$noted" && "$orig" != 0 ]]; then', '    if false; then'),
    ("original replicas not restored in the clone", "(if $orig != null then .spec.replicas = ($orig | tonumber) else . end)", "."),
    ("D-MOVE-RESTORE source scale-down dropped", '        act kube -n "$src" scale deployment/kubelet-csr-approver --replicas=0\n        wait_gone "$sel" pods\n      fi', '        wait_gone "$sel" pods\n      fi'),
    ("D-MOVE-RESTORE source pod drain wait dropped", '        act kube -n "$src" scale deployment/kubelet-csr-approver --replicas=0\n        wait_gone "$sel" pods\n      fi', '        act kube -n "$src" scale deployment/kubelet-csr-approver --replicas=0\n      fi'),
    ("replicas not restored on an existing destination", '      act kube -n "$dst" scale deployment/kubelet-csr-approver --replicas="$dst_noted"\n', ""),
    ("final emptiness check ignores --only", '[[ "$only" == all ]] || names="$only"', ""),
    ("stale Argo tracking-id kept", '        .metadata.annotations["argocd.argoproj.io/tracking-id"])', "        .metadata.annotations[\"x\"])"),
]

STATIC_MUTATIONS = [
    ("Application destination reverted", "tpl", "    namespace: platform-system\n  syncPolicy", "    namespace: kube-system\n  syncPolicy"),
    ("approver Role reverted", "tpl", "kind: Role\n            metadata:\n              name: kubelet-csr-approver\n              namespace: platform-system",
     "kind: Role\n            metadata:\n              name: kubelet-csr-approver\n              namespace: kube-system"),
    ("mesh opt-out dropped from approver", "tpl", "          istio.io/dataplane-mode: none\n", "          app: x\n"),
    ("installer renders into kube-system", "install", "--namespace platform-system", "--namespace kube-system"),
    ("installer skips namespace creation", "install", "kubectl create namespace platform-system --dry-run=client -o yaml | kubectl apply -f -\n", ""),
    ("serving TLS rollout reads kube-system", "serving", "kube -n platform-system get deploy kubelet-csr-approver", "kube -n kube-system get deploy kubelet-csr-approver"),
    ("verify-cluster reads kube-system", "verify", 'check_ready "deployment" "platform-system" "metrics-server"', 'check_ready "deployment" "kube-system" "metrics-server"'),
    ("metrics-server applied verbatim", "addons", 'yq \'(select(.kind != "RoleBinding"', 'kubectl apply -f "$(manifest metrics-server.yaml)"\nyq \'(select(.kind != "RoleBinding"'),
    ("auth-reader RoleBinding moved too", "addons", '(select(.kind != "RoleBinding" and .metadata.namespace', '(select(.metadata.namespace'),
    ("subjects not moved", "addons", "  | (select(.subjects) | .subjects[] | select(.namespace == \"kube-system\") | .namespace) = \"platform-system\"\n", ""),
    ("APIService ref not moved", "addons", "  | (select(.kind == \"APIService\") | .spec.service.namespace) = \"platform-system\"", ""),
    ("metrics-server patch back in kube-system", "addons", "patch deployment metrics-server -n platform-system", "patch deployment metrics-server -n kube-system"),
    ("metrics-server mesh opt-out dropped", "addons", '  {"op": "add",     "path": "/spec/template/metadata/labels/istio.io~1dataplane-mode", "value": "none"},\n', ""),
    ("04-addons.sh guard dropped", "addons", "if kubectl get deployment metrics-server -n kube-system", "if kubectl get deployment metrics-server -n default"),
    ("R441 wiring dropped", "reg", "check R441 ", "check R9441 "),
]


def main() -> int:
    texts = {key: read(rel) for key, rel in PATHS.items()}

    def baseline(check):
        errs = check()
        if errs:
            raise Failed("\n".join(errs))

    def mutant(name, key, old, new, check):
        if old not in texts[key]:
            raise Failed(f"FAIL: mutation needle missing for {name}")
        if not check(texts[key].replace(old, new, 1)):
            raise Failed(f"FAIL: {'script' if key == 'move' else 'static'} mutation not rejected: {name}")

    cases = [("baseline static", lambda: baseline(lambda: check_static(texts))),
             ("baseline script", lambda: baseline(lambda: check_script(texts["move"], SUCCESS_WAIT)))]
    if "--mutation-verify" in sys.argv:
        cases += [(m[0], lambda m=m: mutant(*m, lambda text, key=m[1]: check_static({**texts, key: text})))
                  for m in STATIC_MUTATIONS]
        cases += [(m[0], lambda m=m: mutant(m[0], "move", m[1], m[2], check_script)) for m in SCRIPT_MUTATIONS]
    try:
        run_cases(cases)
    except Failed as exc:
        print(exc, file=sys.stderr)
        return 1
    if "--mutation-verify" in sys.argv:
        print(f"PASS: R441 platform-system move for metrics-server and kubelet-csr-approver "
              f"({len(STATIC_MUTATIONS) + len(SCRIPT_MUTATIONS)} mutations rejected)")
        return 0
    print("PASS: R441 platform-system move for metrics-server and kubelet-csr-approver")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
