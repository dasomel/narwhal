#!/usr/bin/env python3
"""R432: Grafana Tempo & Loki datasource provisioning, port 3200 fix, and GitOps/bootstrap ownership.

Verifies that:
  1. gitops/resources/grafana-datasources.yaml defines ConfigMap monitoring/grafana-datasources-extra
     with label grafana_datasource: "1" and data key datasources.yaml (never datasource.yaml, which
     would collide with prometheus-stack-kube-prom-grafana-datasource in sidecar provisioning).
  2. datasources.yaml defines:
       - Loki: type=loki, uid=loki, access=proxy, url=http://loki:3100, isDefault=false,
         jsonData.derivedFields linking trace_id/traceID/traceId (32-hex) -> datasourceUid=tempo
         with url="$${__value.raw}".
       - Tempo: type=tempo, uid=tempo, access=proxy, url=http://tempo:3200 (Service/tempo HTTP API
         port 3200, never 3100), isDefault=false, jsonData.tracesToLogsV2 linking datasourceUid=loki
         with k8s.namespace.name->namespace and k8s.pod.name->pod tags.
  3. Exactly one GitOps Application (gitops/charts/narwhal-apps/templates/grafana-datasources.yaml)
     owns gitops/resources/grafana-datasources.yaml (project=platform, destination.namespace=monitoring,
     automated prune+selfHeal, ServerSideApply=true); prometheus-stack.yaml does not duplicate
     additionalDataSources; check-gitops-resource-ownership.py does not exclude grafana-datasources.yaml;
     docs/common/upgrade-waves.json registers grafana-datasources under NOT_YET_MODELLED.
  4. prometheus-stack.yaml and scripts/cluster/08-2-monitoring.sh keep the Grafana datasources sidecar
     enabled on ConfigMaps, and 08-2-monitoring.sh applies grafana-datasources.yaml fail-closed at
     bootstrap.
  5. docs/common/unified-observability-contract.md cites http://tempo:3200 (no stale http://tempo:3100).
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
DS_RES = "gitops/resources/grafana-datasources.yaml"
DS_APP = "gitops/charts/narwhal-apps/templates/grafana-datasources.yaml"
PROM_APP = "gitops/charts/narwhal-apps/templates/prometheus-stack.yaml"
MON_SH = "scripts/cluster/08-2-monitoring.sh"
OWNERSHIP_PY = "scripts/test/lib/check-gitops-resource-ownership.py"
WAVES_JSON = "docs/common/upgrade-waves.json"
CONTRACT_MD = "docs/common/unified-observability-contract.md"
APPS_CHART = "gitops/charts/narwhal-apps"


def _check_datasource_cm(root: Path, errors: list[str]) -> None:
    res_path = root / DS_RES
    if not res_path.is_file():
        errors.append(f"missing {DS_RES}")
        return
    docs = [d for d in yaml.safe_load_all(res_path.read_text(encoding="utf-8")) if isinstance(d, dict)]
    if len(docs) != 1:
        errors.append(f"{DS_RES}: expected exactly 1 YAML document, found {len(docs)}")
        return
    cm = docs[0]
    if cm.get("apiVersion") != "v1" or cm.get("kind") != "ConfigMap":
        errors.append(f"{DS_RES}: must be apiVersion=v1 kind=ConfigMap")
    meta = cm.get("metadata") or {}
    if meta.get("name") != "grafana-datasources-extra":
        errors.append(f"{DS_RES}: metadata.name must be grafana-datasources-extra, got {meta.get('name')!r}")
    if meta.get("namespace") != "monitoring":
        errors.append(f"{DS_RES}: metadata.namespace must be monitoring, got {meta.get('namespace')!r}")
    labels = meta.get("labels") or {}
    if labels.get("grafana_datasource") != "1":
        errors.append(f"{DS_RES}: metadata.labels.grafana_datasource must be '1', got {labels.get('grafana_datasource')!r}")

    data = cm.get("data") or {}
    if "datasource.yaml" in data:
        errors.append(f"{DS_RES}: data key 'datasource.yaml' collides with prometheus-stack-kube-prom-grafana-datasource")
    raw_inner = data.get("datasources.yaml")
    if not isinstance(raw_inner, str) or not raw_inner.strip():
        errors.append(f"{DS_RES}: data['datasources.yaml'] must be a non-empty string")
        return

    inner = yaml.safe_load(raw_inner)
    if not isinstance(inner, dict) or inner.get("apiVersion") != 1:
        errors.append(f"{DS_RES}: inner datasources.yaml must set apiVersion: 1")
        return
    ds_list = inner.get("datasources")
    if not isinstance(ds_list, list) or len(ds_list) != 2:
        errors.append(f"{DS_RES}: inner datasources.yaml must define exactly 2 datasources (Loki, Tempo)")
        return

    by_name = {d.get("name"): d for d in ds_list if isinstance(d, dict)}
    loki = by_name.get("Loki")
    tempo = by_name.get("Tempo")
    if not loki:
        errors.append(f"{DS_RES}: missing Loki datasource")
    else:
        if loki.get("type") != "loki":
            errors.append(f"{DS_RES}: Loki type must be 'loki', got {loki.get('type')!r}")
        if loki.get("uid") != "loki":
            errors.append(f"{DS_RES}: Loki uid must be 'loki', got {loki.get('uid')!r}")
        if loki.get("access") != "proxy":
            errors.append(f"{DS_RES}: Loki access must be 'proxy', got {loki.get('access')!r}")
        if loki.get("url") != "http://loki:3100":
            errors.append(f"{DS_RES}: Loki url must be 'http://loki:3100', got {loki.get('url')!r}")
        if loki.get("isDefault") is not False:
            errors.append(f"{DS_RES}: Loki isDefault must be false")
        derived = (loki.get("jsonData") or {}).get("derivedFields")
        if not isinstance(derived, list) or not derived:
            errors.append(f"{DS_RES}: Loki jsonData.derivedFields must be a non-empty list")
        else:
            df = derived[0]
            if not isinstance(df, dict):
                errors.append(f"{DS_RES}: Loki derivedFields[0] must be a dict")
            else:
                if df.get("datasourceUid") != "tempo":
                    errors.append(f"{DS_RES}: Loki derivedFields[0].datasourceUid must be 'tempo', got {df.get('datasourceUid')!r}")
                if df.get("url") != "$${__value.raw}":
                    errors.append(f"{DS_RES}: Loki derivedFields[0].url must be '$${{__value.raw}}', got {df.get('url')!r}")
                regex = df.get("matcherRegex")
                if not isinstance(regex, str) or not regex:
                    errors.append(f"{DS_RES}: Loki derivedFields[0].matcherRegex must be a non-empty string")
                else:
                    sample_tid = "0123456789abcdef0123456789abcdef"
                    m = re.search(regex, f'msg="ok" trace_id={sample_tid}')
                    if not m or m.group(1) != sample_tid:
                        errors.append(f"{DS_RES}: Loki derivedFields[0].matcherRegex failed to capture 32-hex trace_id")

    if not tempo:
        errors.append(f"{DS_RES}: missing Tempo datasource")
    else:
        if tempo.get("type") != "tempo":
            errors.append(f"{DS_RES}: Tempo type must be 'tempo', got {tempo.get('type')!r}")
        if tempo.get("uid") != "tempo":
            errors.append(f"{DS_RES}: Tempo uid must be 'tempo', got {tempo.get('uid')!r}")
        if tempo.get("access") != "proxy":
            errors.append(f"{DS_RES}: Tempo access must be 'proxy', got {tempo.get('access')!r}")
        if tempo.get("url") != "http://tempo:3200":
            errors.append(f"{DS_RES}: Tempo url must be 'http://tempo:3200' (not 3100), got {tempo.get('url')!r}")
        if tempo.get("isDefault") is not False:
            errors.append(f"{DS_RES}: Tempo isDefault must be false")
        t2l = (tempo.get("jsonData") or {}).get("tracesToLogsV2")
        if not isinstance(t2l, dict):
            errors.append(f"{DS_RES}: Tempo jsonData.tracesToLogsV2 must be a dict")
        else:
            if t2l.get("datasourceUid") != "loki":
                errors.append(f"{DS_RES}: Tempo tracesToLogsV2.datasourceUid must be 'loki', got {t2l.get('datasourceUid')!r}")
            if t2l.get("filterByTraceID") is not False:
                errors.append(f"{DS_RES}: Tempo tracesToLogsV2.filterByTraceID must be false")
            tags = t2l.get("tags")
            if not isinstance(tags, list):
                errors.append(f"{DS_RES}: Tempo tracesToLogsV2.tags must be a list")
            else:
                tag_pairs = {(t.get("key"), t.get("value")) for t in tags if isinstance(t, dict)}
                required_tags = {("k8s.namespace.name", "namespace"), ("k8s.pod.name", "pod")}
                if not required_tags.issubset(tag_pairs):
                    errors.append(f"{DS_RES}: Tempo tracesToLogsV2.tags must map {required_tags!r}, got {tag_pairs!r}")


def _check_gitops_ownership(root: Path, errors: list[str], run_helm: bool = True) -> None:
    app_path = root / DS_APP
    if not app_path.is_file():
        errors.append(f"missing {DS_APP}")
        return
    raw_app = app_path.read_text(encoding="utf-8").replace("{{ .Values.repoURL }}", "http://gitea.local/repo.git")
    app = yaml.safe_load(raw_app)
    if not isinstance(app, dict) or app.get("kind") != "Application":
        errors.append(f"{DS_APP}: must define an ArgoCD Application")
        return
    meta = app.get("metadata") or {}
    if meta.get("name") != "grafana-datasources" or meta.get("namespace") != "devtools":
        errors.append(f"{DS_APP}: metadata must be devtools/grafana-datasources")
    spec = app.get("spec") or {}
    if spec.get("project") != "platform":
        errors.append(f"{DS_APP}: spec.project must be 'platform', got {spec.get('project')!r}")
    src = spec.get("source") or {}
    if src.get("path") != "resources":
        errors.append(f"{DS_APP}: spec.source.path must be 'resources', got {src.get('path')!r}")
    if (src.get("directory") or {}).get("include") != "grafana-datasources.yaml":
        errors.append(f"{DS_APP}: spec.source.directory.include must be 'grafana-datasources.yaml'")
    dest = spec.get("destination") or {}
    if dest.get("namespace") != "monitoring":
        errors.append(f"{DS_APP}: spec.destination.namespace must be 'monitoring', got {dest.get('namespace')!r}")
    sync = spec.get("syncPolicy") or {}
    auto = sync.get("automated") or {}
    if auto.get("prune") is not True or auto.get("selfHeal") is not True:
        errors.append(f"{DS_APP}: syncPolicy.automated must enable prune and selfHeal")
    if "ServerSideApply=true" not in (sync.get("syncOptions") or []):
        errors.append(f"{DS_APP}: syncPolicy.syncOptions must include ServerSideApply=true")

    # Ensure exactly one template in narwhal-apps includes grafana-datasources.yaml
    templates_dir = root / APPS_CHART / "templates"
    include_owners = []
    for tpl in sorted(templates_dir.glob("*.yaml")):
        text = tpl.read_text(encoding="utf-8")
        if "grafana-datasources.yaml" in text:
            include_owners.append(tpl.name)
    if include_owners != ["grafana-datasources.yaml"]:
        errors.append(f"expected single template owner ['grafana-datasources.yaml'], found {include_owners!r}")

    if run_helm:
        proc = subprocess.run(
            ["helm", "template", "narwhal-apps", str(root / APPS_CHART)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            errors.append(f"helm template narwhal-apps failed: {proc.stderr.strip()[:240]}")
        else:
            rendered = [d for d in yaml.safe_load_all(proc.stdout) if isinstance(d, dict)]
            ds_apps = [
                d for d in rendered
                if d.get("kind") == "Application"
                and (d.get("metadata") or {}).get("name") == "grafana-datasources"
            ]
            if len(ds_apps) != 1:
                errors.append(f"helm template narwhal-apps must render 1 grafana-datasources Application, got {len(ds_apps)}")

    ownership_text = (root / OWNERSHIP_PY).read_text(encoding="utf-8")
    exclusions_block = ownership_text.split("EXCLUSIONS = {", 1)[1].split("}", 1)[0]
    if "grafana-datasources.yaml" in exclusions_block:
        errors.append(f"{OWNERSHIP_PY}: EXCLUSIONS must not exempt grafana-datasources.yaml")

    waves = json.loads((root / WAVES_JSON).read_text(encoding="utf-8"))
    not_modelled = waves.get("NOT_YET_MODELLED") or {}
    if not isinstance(not_modelled.get("grafana-datasources"), str) or not not_modelled["grafana-datasources"].strip():
        errors.append(f"{WAVES_JSON}: NOT_YET_MODELLED must register grafana-datasources with a non-empty reason")


def _check_sidecar_and_bootstrap(root: Path, errors: list[str]) -> None:
    prom_text = (root / PROM_APP).read_text(encoding="utf-8")
    prom_doc = yaml.safe_load(prom_text.replace("{{ .Values.baseDomain }}", "local.narwhal.internal"))
    graf_vals = (((prom_doc.get("spec") or {}).get("source") or {}).get("helm") or {}).get("valuesObject", {}).get("grafana") or {}
    if "additionalDataSources" in graf_vals:
        errors.append(f"{PROM_APP}: must not define grafana.additionalDataSources alongside {DS_RES}")
    sc_ds = (graf_vals.get("sidecar") or {}).get("datasources") or {}
    if sc_ds.get("enabled") is not True:
        errors.append(f"{PROM_APP}: grafana.sidecar.datasources.enabled must be true")
    if sc_ds.get("resource") != "configmap":
        errors.append(f"{PROM_APP}: grafana.sidecar.datasources.resource must be 'configmap'")
    if sc_ds.get("label", "grafana_datasource") != "grafana_datasource":
        errors.append(f"{PROM_APP}: grafana.sidecar.datasources.label must match 'grafana_datasource'")
    if str(sc_ds.get("labelValue", "1")) != "1":
        errors.append(f"{PROM_APP}: grafana.sidecar.datasources.labelValue must match '1'")

    mon_text = (root / MON_SH).read_text(encoding="utf-8")
    if "--set grafana.sidecar.datasources.resource=configmap" not in mon_text:
        errors.append(f"{MON_SH}: missing --set grafana.sidecar.datasources.resource=configmap")
    if "additionalDataSources" in mon_text:
        errors.append(f"{MON_SH}: must not set inline additionalDataSources alongside grafana-datasources.yaml")
    guard_str = 'if [ ! -f "/home/vagrant/configs/gitops/resources/grafana-datasources.yaml" ]; then'
    apply_str = "kubectl apply -f /home/vagrant/configs/gitops/resources/grafana-datasources.yaml"
    prom_pos = mon_text.find("helm upgrade --install prometheus-stack")
    guard_pos = mon_text.find(guard_str)
    apply_pos = mon_text.find(apply_str)
    if guard_pos == -1:
        errors.append(f"{MON_SH}: missing fail-closed existence check for grafana-datasources.yaml")
    if apply_pos == -1:
        errors.append(f"{MON_SH}: missing kubectl apply for grafana-datasources.yaml")
    if prom_pos != -1 and apply_pos != -1 and apply_pos < prom_pos:
        errors.append(f"{MON_SH}: grafana-datasources.yaml must be applied after prometheus-stack install")
    if guard_pos != -1 and apply_pos != -1 and guard_pos > apply_pos:
        errors.append(f"{MON_SH}: fail-closed check must precede kubectl apply of grafana-datasources.yaml")

    contract_text = (root / CONTRACT_MD).read_text(encoding="utf-8")
    if "http://tempo:3100" in contract_text:
        errors.append(f"{CONTRACT_MD}: still contains stale http://tempo:3100")
    if "http://tempo:3200" not in contract_text:
        errors.append(f"{CONTRACT_MD}: must document http://tempo:3200")


def validate(root: Path, run_helm: bool = True) -> list[str]:
    errors: list[str] = []
    _check_datasource_cm(root, errors)
    _check_gitops_ownership(root, errors, run_helm=run_helm)
    _check_sidecar_and_bootstrap(root, errors)
    return errors


MUTATIONS: list[tuple[str, str, str, str]] = [
    ("Tempo port reverted to 3100", DS_RES, "url: http://tempo:3200", "url: http://tempo:3100"),
    ("Loki port changed from 3100", DS_RES, "url: http://loki:3100", "url: http://loki:3200"),
    ("Tempo uid removed", DS_RES, "        uid: tempo\n", ""),
    ("Loki uid removed", DS_RES, "        uid: loki\n", ""),
    ("grafana_datasource label value changed", DS_RES, 'grafana_datasource: "1"', 'grafana_datasource: "0"'),
    ("data key collides with datasource.yaml", DS_RES, "  datasources.yaml: |", "  datasource.yaml: |"),
    ("Tempo tracesToLogsV2 datasourceUid broken", DS_RES, "datasourceUid: loki", "datasourceUid: wrong"),
    ("Tempo tracesToLogsV2 filterByTraceID enabled", DS_RES, "filterByTraceID: false", "filterByTraceID: true"),
    ("Tempo tracesToLogsV2 pod tag mapping removed", DS_RES, "              - key: k8s.pod.name\n                value: pod\n", ""),
    ("Loki derivedFields datasourceUid broken", DS_RES, "datasourceUid: tempo", "datasourceUid: wrong"),
    ("Loki derivedFields unescaped __value.raw", DS_RES, 'url: "$${__value.raw}"', 'url: "${__value.raw}"'),
    ("ArgoCD Application include broken", DS_APP, 'include: "grafana-datasources.yaml"', 'include: "other.yaml"'),
    ("ArgoCD Application destination namespace wrong", DS_APP, "namespace: monitoring", "namespace: devtools"),
    ("ArgoCD Application ServerSideApply removed", DS_APP, "      - ServerSideApply=true\n", ""),
    ("prometheus-stack sidecar datasources disabled", PROM_APP, "            datasources:\n              enabled: true", "            datasources:\n              enabled: false"),
    ("08-2-monitoring.sh missing kubectl apply grafana-datasources.yaml", MON_SH, "kubectl apply -f /home/vagrant/configs/gitops/resources/grafana-datasources.yaml", "true"),
    ("08-2-monitoring.sh missing fail-closed check for grafana-datasources.yaml", MON_SH, 'if [ ! -f "/home/vagrant/configs/gitops/resources/grafana-datasources.yaml" ]; then', 'if false; then'),
    ("check-gitops-resource-ownership.py re-adds grafana-datasources.yaml exclusion", OWNERSHIP_PY, '    "gitea-db.yaml": "gitea Application installs the database bootstrap Job",\n', '    "gitea-db.yaml": "gitea Application installs the database bootstrap Job",\n    "grafana-datasources.yaml": "k8s-monitoring Application installs datasource config",\n'),
    ("upgrade-waves.json drops grafana-datasources", WAVES_JSON, '    "grafana-datasources": "Datasource configuration owned with the observability stack.",\n', ""),
    ("unified-observability-contract.md reverts to tempo:3100", CONTRACT_MD, "http://tempo:3200", "http://tempo:3100"),
]


def run_mutations(root: Path) -> int:
    with tempfile.TemporaryDirectory(prefix="r432-grafana-tempo-") as tmp:
        tmp_root = Path(tmp)
        for rel in (DS_RES, DS_APP, PROM_APP, MON_SH, OWNERSHIP_PY, WAVES_JSON, CONTRACT_MD):
            src = root / rel
            dst = tmp_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        shutil.copytree(root / APPS_CHART, tmp_root / APPS_CHART, dirs_exist_ok=True)

        base_errors = validate(tmp_root, run_helm=False)
        if base_errors:
            raise AssertionError(f"clean copy failed validation: {base_errors}")

        for label, rel, old, new in MUTATIONS:
            target = tmp_root / rel
            original = target.read_text(encoding="utf-8")
            if old not in original:
                raise AssertionError(f"mutation anchor not found for {label!r} in {rel}")
            target.write_text(original.replace(old, new, 1), encoding="utf-8")
            try:
                errs = validate(tmp_root, run_helm=False)
                if not errs:
                    raise AssertionError(f"mutation survived undetected: {label}")
            finally:
                target.write_text(original, encoding="utf-8")
    return len(MUTATIONS)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutation-verify", action="store_true")
    args = parser.parse_args()

    errors = validate(ROOT, run_helm=True)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    if args.mutation_verify:
        caught = run_mutations(ROOT)
        print(f"PASS: R432 Grafana Loki/Tempo datasources (:3200, stable UIDs, tracesToLogsV2/derivedFields) + single GitOps/bootstrap owner ({caught} mutations rejected)")
    else:
        print("PASS: R432 Grafana Loki/Tempo datasources (:3200, stable UIDs, tracesToLogsV2/derivedFields) + single GitOps/bootstrap owner")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
