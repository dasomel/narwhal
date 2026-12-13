#!/usr/bin/env python3
"""R312: the Kyverno policy Applications hide no drift (D-KYV-CEL-NO-IGNORE, replaces D-KYV-IGNORE-NARROW #571).

The legacy kyverno.io ClusterPolicy needed a narrow ignoreDifferences list because the Kyverno
webhook defaulted fields into it. The policies.kyverno.io CEL types get no webhook defaults (a
server-side dry-run apply returns a spec identical to git), so the Applications that deliver them
must carry NO ignoreDifferences for the kyverno groups: an ignore would hide real drift in every
policy's validationActions or CEL expressions. This check also keeps the fields that decide a
policy's mode explicit in git (so a CRD default can never make the live object differ).
"""
import copy
import re
import sys

import yaml

APPS = [
    "gitops/charts/narwhal-apps/templates/kyverno-policies.yaml",
    "gitops/charts/narwhal-apps/templates/headlamp-policy.yaml",
    "gitops/charts/narwhal-apps/templates/narwhal-platform.yaml",
]
RESOURCES = [
    "gitops/resources/kyverno-policies.yaml",
    "gitops/resources/headlamp-policy.yaml",
    "gitops/resources/narwhal-portal-policy.yaml",
]
KYVERNO_GROUPS = {"kyverno.io", "policies.kyverno.io"}


def load_app(text):
    # The templates have one Helm directive (repoURL, baseDomain, ...); make them plain scalars.
    return yaml.safe_load(re.sub(r"\{\{[^}]*\}\}", "x", text))


def check(app_texts, res_texts):
    errors = []
    for path, text in app_texts.items():
        app = load_app(text)
        for entry in app["spec"].get("ignoreDifferences") or []:
            if entry.get("group") in KYVERNO_GROUPS:
                errors.append(f"{path}: ignoreDifferences for {entry.get('group')}/{entry.get('kind')} would hide policy drift")
    count = 0
    for path, text in res_texts.items():
        for doc in yaml.safe_load_all(text):
            if not doc:
                continue
            count += 1
            name = doc["metadata"]["name"]
            spec = doc["spec"]
            if doc["kind"] in ("ValidatingPolicy", "ImageValidatingPolicy"):
                if not spec.get("validationActions"):
                    errors.append(f"{name}: validationActions must be explicit in git")
                if "enabled" not in ((spec.get("evaluation") or {}).get("background") or {}):
                    errors.append(f"{name}: evaluation.background.enabled must be explicit in git")
    if count < 14:
        errors.append(f"expected >=14 CEL policies, found {count}")
    return errors


def main():
    app_texts = {p: open(p).read() for p in APPS}
    res_texts = {p: open(p).read() for p in RESOURCES}
    errors = check(app_texts, res_texts)
    if errors:
        print("\n".join(errors))
        return 1
    if "--mutation-verify" in sys.argv:
        ignore = "  ignoreDifferences:\n    - group: {g}\n      kind: {k}\n      jqPathExpressions:\n        - .spec\n"
        for app in APPS:
            for g, k in (("kyverno.io", "ClusterPolicy"), ("policies.kyverno.io", "ValidatingPolicy")):
                mutated = dict(app_texts)
                mutated[app] = app_texts[app].rstrip("\n") + "\n" + ignore.format(g=g, k=k)
                if not check(mutated, res_texts):
                    print(f"mutation not caught: {g}/{k} ignore in {app}")
                    return 1
        for what, edit in (
            ("validationActions", lambda d: d["spec"].pop("validationActions")),
            ("background", lambda d: d["spec"]["evaluation"].pop("background")),
        ):
            mutated = dict(res_texts)
            docs = [d for d in yaml.safe_load_all(res_texts[RESOURCES[0]]) if d]
            target = next(d for d in docs if d["metadata"]["name"] == "disallow-latest-tag")
            edit(copy.deepcopy(target))  # sanity: the key exists
            edit(target)
            mutated[RESOURCES[0]] = yaml.safe_dump_all(docs, sort_keys=False)
            if not check(app_texts, mutated):
                print(f"mutation not caught: implicit {what}")
                return 1
    print("kyverno policy Applications ignore no drift ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
