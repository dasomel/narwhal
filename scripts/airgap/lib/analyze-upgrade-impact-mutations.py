#!/usr/bin/env python3
"""Mutation harness for analyze-upgrade-impact.py (narwhal#47, R467); run it through
`analyze-upgrade-impact.py --mutation-verify`.

Runs the real tool as a subprocess against a temp copy of the model/matrix/templates with mutated
graphs, matrices and candidates, plus the istiod (low, safe) and openbao (high) goldens.
"""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
from typing import Any


def mutation_verify(root: pathlib.Path, me: pathlib.Path, rels: tuple[str, str, str]) -> tuple[int, int]:
    """Expected values come from the requirements (D-47-GRADE), not from running the tool first."""
    model_rel, matrix_rel, templates = rels
    rejected = accepted = 0
    with tempfile.TemporaryDirectory(prefix="upgrade-impact-") as temp:
        tmp = pathlib.Path(temp)
        shutil.copytree(root / templates, tmp / templates)
        (tmp / "docs/common").mkdir(parents=True)
        for rel in (model_rel, matrix_rel):
            shutil.copy2(root / rel, tmp / rel)
        model = json.loads((root / model_rel).read_text(encoding="utf-8"))

        def tool(*extra: str, doc: Any = None, model_doc: Any = None) -> tuple[int, str, Any]:
            if model_doc is not None:
                (tmp / model_rel).write_text(json.dumps(model_doc), encoding="utf-8")
            else:
                shutil.copy2(root / model_rel, tmp / model_rel)
            args = [sys.executable, "-I", str(me), "--root", str(tmp), *extra]
            if doc is not None:
                path = tmp / "candidate.json"
                path.write_text(json.dumps(doc), encoding="utf-8")
                args += ["--candidate", str(path)]
            proc = subprocess.run(args, capture_output=True, text=True, check=False)
            try:
                parsed = json.loads(proc.stdout)
            except json.JSONDecodeError:
                parsed = None  # error exit, or --format md/both
            return proc.returncode, proc.stdout, parsed

        def full(component: str, current: str, target: str, **over: Any) -> dict[str, Any]:
            doc = {"schema_version": "narwhal.upgrade-candidate/1",
                   "candidate": {"component": component, "current": current, "target": target},
                   "k8s_minor": "1.35", "breaking_changes": [], "api_changes": [],
                   "storage_migration": {"required": False, "kind": "none", "reversible": True},
                   "rollback": {"supported": True, "method": "helm-rollback"}}
            doc.update(over)
            for key in [k for k, v in over.items() if v is None]:
                del doc[key]
            return doc

        def reject(label: str, bad, *extra: str, doc: Any = None, model_doc: Any = None) -> None:
            nonlocal rejected
            rc, out, parsed = tool(*extra, doc=doc, model_doc=model_doc)
            if bad is fails:
                if rc == 0:
                    raise AssertionError(f"mutation was accepted: {label}")
            elif rc != 0 or bad(rc, parsed):
                raise AssertionError(f"mutation was accepted or the tool failed: {label} (rc={rc}): {out[:200]}")
            rejected += 1

        def accept(label: str, good, *extra: str, doc: Any = None) -> None:
            nonlocal accepted
            rc, out, parsed = tool(*extra, doc=doc)
            if rc != 0 or not good(parsed):
                raise AssertionError(f"valid variant was rejected: {label} (rc={rc}): {out[:300]}")
            accepted += 1

        def mutated(change) -> dict[str, Any]:
            doc = json.loads(json.dumps(model))
            change(doc["components"])
            return doc

        def mutated_ha(change) -> dict[str, Any]:
            doc = json.loads(json.dumps(model))
            change(doc["ha_preflight"])
            return doc

        fails = lambda rc, _p: rc == 0  # noqa: E731 - the tool must exit non-zero
        # Graph integrity: a bad graph must stop the tool, never yield a verdict.
        base = full("istiod", "1.30.0", "1.30.1")
        reject("depends_on names a component that does not exist", fails, doc=base,
               model_doc=mutated(lambda c: c["istiod"]["depends_on"].append("ghost")))
        # A cycle cannot pass wave monotonicity (every edge must point to a lower wave), so load_graph
        # has no separate cycle DFS; this case names the check that actually fires.
        reject("dependency cycle (rejected by the wave-order rule)", fails, doc=base,
               model_doc=mutated(lambda c: c["kubernetes"]["depends_on"].append("istiod")))
        reject("component without health_gate", fails, doc=base,
               model_doc=mutated(lambda c: c["istiod"].pop("health_gate")))
        reject("component without rollback_ref", fails, doc=base,
               model_doc=mutated(lambda c: c["istiod"].pop("rollback_ref")))
        reject("wave inversion (cilium not after kubernetes)", fails, doc=base,
               model_doc=mutated(lambda c: c["cilium"].update(wave=0)))
        # Candidate input contract.
        reject("unknown top-level candidate key", fails, doc={**base, "surprise": 1})
        reject("unknown nested candidate key", fails, doc={**base, "rollback": {"supported": True, "method": "none", "x": 1}})
        reject("wrong schema_version", fails, doc={**base, "schema_version": "narwhal.upgrade-candidate/2"})
        reject("component name that is not a slug", fails, doc=full("../etc", "1", "2"))
        reject("unknown component is not upgradable", lambda rc, p: rc == 0 and p["upgradable"] is not False,
               doc=full("no-such-component", "1.0.0", "1.1.0"))
        reject("unknown component is never safe", lambda rc, p: rc == 0 and p["safe_to_upgrade"] is True,
               doc=full("no-such-component", "1.0.0", "1.1.0"))
        # Verdict logic.
        reject("target above the istio max still upgradable", lambda rc, p: p["upgradable"] is not False,
               doc=full("istiod", "1.30.1", "1.31.0"))
        reject("target below the cilium min still upgradable", lambda rc, p: p["upgradable"] is not False,
               doc=full("cilium", "1.17.2", "1.18.9"))
        reject("kubernetes target outside the matrix still upgradable", lambda rc, p: p["upgradable"] is not False,
               doc=full("kubernetes", "1.35.7", "1.36.0"))
        for missing in ("breaking_changes", "api_changes", "storage_migration", "rollback", "k8s_minor"):
            reject(f"missing {missing} judged safe", lambda rc, p, m=missing: p["safe_to_upgrade"] is True or m not in p["unknown_inputs"],
                   doc=full("istiod", "1.30.0", "1.30.1", **{missing: None}))
        reject("storage migration required but grade not high", lambda rc, p: p["disruption"]["grade"] != "high",
               doc=full("istiod", "1.30.0", "1.30.1", storage_migration={"required": True, "kind": "db-schema", "reversible": True}))
        reject("irreversible storage migration still safe", lambda rc, p: p["safe_to_upgrade"] is not False or p["rollback"]["supported"] is not False,
               doc=full("istiod", "1.30.0", "1.30.1", storage_migration={"required": True, "kind": "etcd-storage-version", "reversible": False}))
        reject("high breaking change but grade not high", lambda rc, p: p["disruption"]["grade"] != "high",
               doc=full("istiod", "1.30.0", "1.30.1", breaking_changes=[{"id": "B1", "severity": "high", "summary": "s", "source": "notes"}]))
        reject("medium breaking change graded low", lambda rc, p: p["disruption"]["grade"] != "medium" or p["safe_to_upgrade"] is True,
               doc=full("istiod", "1.30.0", "1.30.1", breaking_changes=[{"id": "B2", "severity": "medium", "summary": "s", "source": "notes"}]))
        reject("API removed without conversion still upgradable", lambda rc, p: p["upgradable"] is not False or p["safe_to_upgrade"] is not False,
               doc=full("istiod", "1.30.0", "1.30.1", api_changes=[{"kind": "CRD", "group_kind": "a.io/Foo", "action": "removed", "conversion": "none"}]))
        reject("API deprecated graded low", lambda rc, p: p["disruption"]["grade"] != "medium",
               doc=full("istiod", "1.30.0", "1.30.1", api_changes=[{"kind": "API", "group_kind": "a.io/Foo", "action": "deprecated", "conversion": "none"}]))
        reject("rollback unsupported still safe", lambda rc, p: p["safe_to_upgrade"] is not False,
               doc=full("istiod", "1.30.0", "1.30.1", rollback={"supported": False, "method": "none"}))
        reject("allowlisted component with all metadata judged safe or below medium",
               lambda rc, p: p["safe_to_upgrade"] is True or p["disruption"]["grade"] not in ("medium", "high"),
               doc=full("harbor", "2.14.0", "2.14.1"))
        reject("wide-blast-radius component graded low", lambda rc, p: p["disruption"]["grade"] != "high",
               doc=full("cert-manager", "1.19.0", "1.19.1"))
        # D-47-VERSION-DELTA: current is part of the verdict, not only the target.
        not_upgrade = lambda rc, p: p["upgradable"] is not False or p["safe_to_upgrade"] is not False  # noqa: E731
        reject("downgrade judged an upgrade", not_upgrade, doc=full("istiod", "1.30.1", "1.29.0"))
        reject("same version judged an upgrade", not_upgrade, doc=full("istiod", "1.30.1", "1.30.1"))
        reject("same version with a v prefix judged an upgrade", not_upgrade, doc=full("istiod", "v1.30.1", "1.30.1"))
        reject("pre-release downgrade to its predecessor judged an upgrade", not_upgrade,
               doc=full("istiod", "1.30.1", "1.30.1-rc.0"))
        grade_below_medium = lambda rc, p: p["disruption"]["grade"] not in ("medium", "high") or p["safe_to_upgrade"] is True  # noqa: E731
        reject("two-minor skip graded below medium", grade_below_medium, doc=full("istiod", "1.28.0", "1.30.1"))
        reject("major change graded below medium", grade_below_medium, doc=full("istiod", "0.1", "1.30"))
        reject("pre-release target graded below medium", grade_below_medium, doc=full("istiod", "1.30.0", "1.30.1-rc.0"))
        reject("kubernetes minor skip still upgradable", lambda rc, p: p["upgradable"] is not False,
               doc=full("kubernetes", "1.33.0", "1.35.0"))
        for label, cur, tgt in (("garbage current", "foo", "1.30.1"), ("garbage target", "1.30.0", "latest"),
                                ("trailing newline target", "1.30.0", "1.30.1\n"), ("single-number current", "1", "1.30.1")):
            reject(f"{label} judged safe", lambda rc, p: p["safe_to_upgrade"] is True or not any(
                u.startswith(("current version", "target version")) for u in p["unknown_inputs"]),
                doc=full("istiod", cur, tgt))
        # Compat evidence: no upper bound or no covering row is unknown, never in-range.
        matrix = json.loads((root / matrix_rel).read_text(encoding="utf-8"))
        nomax = json.loads(json.dumps(matrix))
        nomax["supportedRows"]["1.35"]["istio"].pop("max", None)
        badmax = json.loads(json.dumps(matrix))
        badmax["supportedRows"]["1.35"]["istio"]["max"] = "latest"
        for label, mdoc, expected in (("compat row without max", nomax, "in-range-min-only"), ("unparseable compat max", badmax, "no-row")):
            (tmp / matrix_rel).write_text(json.dumps(mdoc), encoding="utf-8")
            reject(f"{label} judged safe", lambda rc, p, e=expected: p["safe_to_upgrade"] is True or p["compat"]["status"] != e
                   or "compat upper bound" not in p["unknown_inputs"], doc=base)
        shutil.copy2(root / matrix_rel, tmp / matrix_rel)
        reject("component without a compat row judged safe", lambda rc, p: p["safe_to_upgrade"] is True
               or "compat evidence" not in p["unknown_inputs"],
               doc=full("headlamp", "0.30.0", "0.30.1"))
        # A known low risk with a missing input is unknown, not low.
        low_break = [{"id": "L1", "severity": "low", "summary": "s", "source": "notes"}]
        reject("low breaking change with k8s_minor missing graded low or safe",
               lambda rc, p: p["safe_to_upgrade"] is True or p["disruption"]["grade"] != "unknown",
               doc=full("istiod", "1.30.0", "1.30.1", breaking_changes=low_break, k8s_minor=None))
        reject("rollback missing judged safe", lambda rc, p: p["safe_to_upgrade"] is True or "rollback" not in p["unknown_inputs"],
               doc=full("istiod", "1.30.0", "1.30.1", rollback=None))
        reject("component outside the model has no ha classification unknown", lambda rc, p: p["safe_to_upgrade"] is True,
               doc=full("falco", "0.40.0", "0.41.0"))
        # The ha classification gap itself: a component present in the graph but in neither ha set.
        reject("graph component without ha classification judged safe",
               lambda rc, p: p["safe_to_upgrade"] is True or "ha_preflight classification" not in p["unknown_inputs"],
               doc=full("istiod", "1.30.0", "1.30.1"), model_doc=mutated_ha(lambda ha: ha["enforced"].pop("istiod")))
        # Contradictory facts are rejected, not guessed.
        reject("rollback supported with method none", fails, doc=full("istiod", "1.30.0", "1.30.1", rollback={"supported": True, "method": "none"}))
        reject("rollback unsupported with a method", fails, doc=full("istiod", "1.30.0", "1.30.1", rollback={"supported": False, "method": "helm-rollback"}))
        reject("storage required with kind none", fails, doc=full("istiod", "1.30.0", "1.30.1",
               storage_migration={"required": True, "kind": "none", "reversible": True}))
        reject("storage not required but irreversible", fails, doc=full("istiod", "1.30.0", "1.30.1",
               storage_migration={"required": False, "kind": "db-schema", "reversible": False}))
        # Valid variants and goldens.
        accept("golden istiod: enforced HA with every input supplied is low and safe",
               lambda p: p["disruption"]["grade"] == "low" and p["safe_to_upgrade"] is True and p["upgradable"] is True
               and p["ha_preflight"]["class"] == "enforced" and p["compat"]["status"] == "in-range"
               and p["graph"]["upstream_deps"] == ["kubernetes", "cilium", "cert-manager", "istio-base", "istio-cni"]
               and p["graph"]["downstream_dependents"] == ["ztunnel", "prometheus-stack", "tempo", "headlamp"]
               and p["unknown_inputs"] == [] and any(q["kind"] == "ha-preflight" for q in p["prerequisites"]),
               doc=base)
        accept("golden openbao: ha-failover declared but allowlisted is high",
               lambda p: p["disruption"]["grade"] == "high" and p["ha_preflight"]["class"] == "allowlisted"
               and p["safe_to_upgrade"] is False and p["compat"]["status"] == "not-covered"
               and "storage" in p["affected"]["namespaces"],
               doc=full("openbao", "2.2.0", "2.2.1"))
        accept("v-prefixed one-minor upgrade is accepted and safe",
               lambda p: p["upgradable"] is True and p["safe_to_upgrade"] is True and p["disruption"]["grade"] == "low",
               doc=full("istiod", "v1.29.2", "v1.30.0"))
        accept("NOT_YET_MODELLED component reports that it is listed as not yet modelled",
               lambda p: p["upgradable"] is False and "not yet modelled" in p["disruption"]["reasons"][0]
               and "not yet modelled" in p["ha_preflight"]["reason"],
               doc=full("falco", "0.40.0", "0.41.0"))
        accept("component absent from the model says so instead of claiming it is listed",
               lambda p: "not yet modelled" not in p["disruption"]["reasons"][0] and "upgrade-waves.json" in p["disruption"]["reasons"][0],
               doc=full("no-such-component", "1.0.0", "1.1.0"))
        accept("leaf component has no dependents and a single-entry order",
               lambda p: p["graph"]["downstream_dependents"] == [] and p["affected"]["components"] == ["velero-ui"],
               doc=full("velero-ui", "1.0.0", "1.0.1"))
        accept("bootstrap component namespace is reported as unknown",
               lambda p: p["affected"]["namespace_by_component"]["cilium"] == "unknown" and "unknown" in p["affected"]["namespaces"],
               doc=full("cilium", "1.19.3", "1.19.4"))
        accept("flag-only candidate: no metadata means unknown, never safe",
               lambda p: p["safe_to_upgrade"] == "unknown" and p["disruption"]["grade"] == "unknown"
               and set(p["unknown_inputs"]) >= {"breaking_changes", "api_changes", "storage_migration", "rollback", "k8s_minor"},
               "--component", "istiod", "--current", "1.30.0", "--target", "1.30.1")
        accept("flag form with --k8s-minor resolves the compat row",
               lambda p: p["compat"]["row_ref"] == "supportedRows.1.35.istio",
               "--component", "istiod", "--current", "1.30.0", "--target", "1.30.1", "--k8s-minor", "1.35")
        # Determinism and format.
        rc1, out1, _ = tool("--format", "both", doc=base)
        rc2, out2, _ = tool("--format", "both", doc=base)
        if rc1 != 0 or out1 != out2 or "| safe_to_upgrade | true |" not in out1:
            raise AssertionError("output is not deterministic or the markdown table is missing")
        accepted += 1
        rc3, out3, _ = tool("--format", "json", "--timestamp", "2026-12-08T00:00:00Z", doc=base)
        if rc3 != 0 or json.loads(out3).get("generated_at") != "2026-12-08T00:00:00Z":
            raise AssertionError("--timestamp was not injected")
        accepted += 1
        reject("malformed --timestamp", fails, "--timestamp", "yesterday", doc=base)
    return rejected, accepted
