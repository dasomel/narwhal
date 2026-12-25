#!/usr/bin/env python3
"""R457: kube-apiserver audit log -> Alloy -> Loki pipeline (narwhal#357, D-357-AUDIT-INGEST).

Usage: check-audit-log-pipeline.py [--mutation-verify]

Pins, in both the GitOps k8s-monitoring Application and the 08-2-monitoring.sh bootstrap values
(which must carry the identical audit block inside collectors.alloy-logs.extraConfig):
  - the Alloy file source path equals the apiserver --audit-log-path (02-init-cluster.sh);
  - the file is read through the DaemonSet's read-only /var/log hostPath (filesystem-log-reader
    preset, daemonset controller, no writable override), and the audit directory is created only by
    the control-plane scripts, so non-control-plane nodes ship nothing;
  - the Loki label set is fixed and low-cardinality: only __path__ + job="kube-apiserver-audit" at the
    source, one constant node label from sys.env("HOSTNAME") (the node name: the k8s-monitoring chart's own
    pod-log discovery uses it as spec.nodeName; no extraEnv needed), no other labels/structured-metadata/
    regex stage in the audit process, one loki.write receiver;
  - bodies cannot reach Loki: both audit-policy heredocs (init + join) use only None/Metadata levels,
    and the pipeline drops a line whose TOP-LEVEL requestObject/responseObject key is present
    (stage.json extract + stage.drop on the extracted value, never a whole-line regex that a nested key
    such as an impersonation user-extra could trigger); stage.json drop_malformed = true so a non-JSON line
    cannot skip those drops (Alloy v1.23.0, k8s-monitoring 4.6.4); a lease line is dropped as
    audit_lease_noise only for verb = update on resource leases by an exact allowlisted
    (namespace, username) heartbeat writer (joined source verb;resource;namespace;username, anchored RE2,
    every service account named in full, never a `.+`/`.*` wildcard in a service-account part), plus kube-vip's
    kubernetes-admin on exactly kube-system/plndr-cp-lock (second stage pinning objectRef.name); create/delete/
    patch, humans, unknown SAs and a known SA in another namespace stay recorded;
  - D-1155-CUT (narwhal#1155): after the drops, one stage.template + stage.output rebuild ONLY a line over a
    threshold below Loki's max_line_size (262144) from its parsed JSON: the single thing the template prints is
    toRawJson of the event (so the line stays valid JSON and a shorter line is untouched), capped values stay
    above the portal parser's own caps, the administrator groups and the last source IP survive, the top-level
    narwhalTruncated mark is always set, and no literal Go-template opening braces reach extraConfig (the
    k8s-monitoring chart runs Helm tpl over it); the whole audit loki.process block is pinned by SHA-256 in
    each copy and its stages by an exact ordered list, so no edit inside it can change what a line says without
    a new local run (scripts/test/audit-cut-local.py); the portal parser reads the mark;
  - the portal reader queries exactly {job="kube-apiserver-audit"} and reports zero lines over a window
    of 5 minutes or more as unavailable/no_audit_lines, never empty.
"""
import copy
import hashlib
import re
import sys
from pathlib import Path

import yaml

K8SMON = "gitops/charts/narwhal-apps/templates/k8s-monitoring.yaml"
MON_SH = "scripts/cluster/08-2-monitoring.sh"
INIT = "scripts/cluster/02-init-cluster.sh"
JOIN = "scripts/cluster/02-join-control-plane.sh"
READER = "portal/src/lib/k8s-audit-source.ts"
REG = "scripts/test/regression-check-kakao.sh"
PARSER = "portal/src/lib/k8s-audit-event.ts"
FILES = {"gitops": K8SMON, "boot": MON_SH, "init": INIT, "join": JOIN, "reader": READER, "reg": REG, "parser": PARSER}

JOB = "kube-apiserver-audit"
# D-357-AUDIT-INGEST: drop a lease line only for verb = update on leases by an exact allowlisted
# (namespace, username) heartbeat writer. Anchored both ends; the joined source is
# "<verb>;<resource>;<namespace>;<username>" (stage.drop separator default ";"). Adding a writer = one new
# alternative here and in both blocks (owner doc: docs/common/unified-observability-contract.md).
LEASE_WRITERS = [
    "kube-node-lease;system:node:[a-z0-9.-]+",
    "kube-system;system:(?:kube-controller-manager|kube-scheduler|apiserver)",
    "kube-system;system:serviceaccount:kube-system:(?:csi-nfs-controller-sa|cilium-operator)",
    "kube-system;system:serviceaccount:platform-system:(?:cert-manager|cert-manager-cainjector)",
    "platform-system;system:serviceaccount:platform-system:(?:kyverno-admission-controller|kyverno-reports-controller|kyverno-cleanup-controller|kyverno-background-controller|cnpg-cloudnative-pg|kubelet-csr-approver|apisix-ingress-controller)",
    "monitoring;system:serviceaccount:monitoring:k8s-monitoring-alloy-operator",
    "chaos-testing;system:serviceaccount:chaos-testing:chaos-controller-manager",
    "istio-system;system:serviceaccount:istio-system:istiod",
]
LEASE_EXPR = "^update;leases;(?:" + "|".join(LEASE_WRITERS) + ")$"
# kube-vip renews kube-system/plndr-cp-lock as kubernetes-admin (admin.conf); pin the lease name too.
LEASE_VIP_EXPR = "^update;leases;kube-system;plndr-cp-lock;kubernetes-admin$"
EXPECTED_JSON = {"audit_request_object": "requestObject", "audit_response_object": "responseObject", "audit_verb": "verb", "audit_resource": "objectRef.resource", "audit_ns": "objectRef.namespace", "audit_name": "objectRef.name", "audit_user": "user.username"}
EXPECTED_DROPS = [
    ("audit_request_object", ".+", "audit_body"),
    ("audit_response_object", ".+", "audit_body"),
    ("audit_verb,audit_resource,audit_ns,audit_user", LEASE_EXPR, "audit_lease_noise"),
    ("audit_verb,audit_resource,audit_ns,audit_name,audit_user", LEASE_VIP_EXPR, "audit_lease_noise"),
]
AUDIT_DIR = "/var/log/kubernetes/audit"
CONTROL_PLANE_SCRIPTS = [INIT, JOIN]
SAFE_LEVELS = {"None", "Metadata"}


def values_object(text: str) -> dict:
    text = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("{{"))
    doc = yaml.safe_load(text) or {}
    return (((doc.get("spec") or {}).get("source") or {}).get("helm") or {}).get("valuesObject") or {}


def boot_values(text: str) -> dict:
    m = re.search(r"cat <<'K8SMONVALUES' > /tmp/k8s-monitoring-values\.yaml\n(.*?)\nK8SMONVALUES\n", text, flags=re.S)
    return (yaml.safe_load(m.group(1)) or {}) if m else {}


def collector(vals: dict) -> dict:
    c = (vals.get("collectors") or {}).get("alloy-logs")
    return c if isinstance(c, dict) else {}


def eval_cap(expr: str) -> int:
    n = 1
    for f in expr.split("*"):
        n *= int(f)
    return n


def audit_blocks(extra: str) -> dict[str, str]:
    """Return {'<kind> <name>': body} for the three kube_apiserver_audit components."""
    out: dict[str, str] = {}
    for m in re.finditer(r'^(local\.file_match|loki\.source\.file|loki\.process) "kube_apiserver_audit" \{\n(.*?)^\}', extra, flags=re.S | re.M):
        out[m.group(1)] = m.group(2)
    return out


def policy_levels(text: str, label: str, errors: list[str]) -> None:
    m = re.search(r"cat <<'AUDEOF' \| sudo tee /etc/kubernetes/audit/audit-policy\.yaml >/dev/null\n(.*?)\nAUDEOF\n", text, flags=re.S)
    if not m:
        errors.append(f"{label}: audit-policy heredoc not found")
        return
    policy = yaml.safe_load(m.group(1)) or {}
    levels = [r.get("level") for r in policy.get("rules") or []]
    if not levels or any(l not in SAFE_LEVELS for l in levels):
        errors.append(f"{label}: audit policy levels must be only None/Metadata (Request/RequestResponse put bodies in the log), got {levels}")


LOKI_MAX_LINE = 262144  # Loki default max_line_size "256KB" (pkg/validation/limits.go, v3.7.11); neither file raises it
KEPT_FIELDS = ["kind", "apiVersion", "level", "auditID", "stage", "requestURI", "verb", "user", "impersonatedUser", "authenticationMetadata",
               "sourceIPs", "userAgent", "objectRef", "responseStatus", "requestReceivedTimestamp", "stageTimestamp", "annotations"]
ADMIN_GROUPS = '(list "system:masters" "kubeadm:cluster-admins" "oidc:cluster-admin")'


# Stages of the audit loki.process, in order. Anything else can rewrite or lose a line.
STAGES = ["stage.json", "stage.drop", "stage.drop", "stage.drop", "stage.drop", "stage.template", "stage.output", "stage.static_labels", "stage.tenant"]
# SHA-256 of the whole audit loki.process body in each copy (each line stripped, empty lines removed). The semantic
# checks below read text, not Alloy syntax: `stage . limit` or a block comment around the drops gets past them, and
# they cannot see every template edit (a changed verb, a removed username). Comments are hashed too: removing them
# would need an Alloy and template lexer. Cost: a comment edit also needs a new digest.
PROCESS_SHA256 = "9d7b17f28579aa50191e3ac9766383da8315c1bfb466794ab845cfbd1f9428b3"
LOCAL_CASES = (
    "run scripts/test/audit-cut-local.py <alloy> <loki> with the pinned release binaries and get PASS (lines up to the "
    "threshold byte-identical; long URI, X-Forwarded-For, Audit-ID, multi-byte and invalid-byte cuts, 20000 groups with "
    "system:masters last, 60000 extras, many annotations, forged mark, every field at its maximum below Loki's 262144, "
    "body and lease drops), then feed the multi-byte lines to the portal parser: marked, and no U+FFFD at a cut"
)


def digest(proc: str) -> str:
    return hashlib.sha256("\n".join(l.strip() for l in proc.split("\n") if l.strip()).encode()).hexdigest()

def actions(tmpl: str) -> tuple[list[tuple[int, str]], str]:
    """Split a << >> template into (block depth, action) pairs and the text outside the actions."""
    out, depth = [], 0
    for a in re.findall(r"<<- (.*?) ->>", tmpl, flags=re.S):
        word = a.split()[0]
        if word == "end":
            depth -= 1
        out.append((depth, a))
        if word in ("define", "if", "range", "with", "block"):
            depth += 1
    return out, re.sub(r"<<- .*? ->>", "", tmpl, flags=re.S)


def check_cut(label: str, proc: str, extra: str, portal: dict[str, int], errors: list[str]) -> None:
    def err(msg: str) -> None:
        errors.append(f"{label}: D-1155-CUT {msg}")

    if "{{" in extra:
        err("extraConfig must not contain literal '{{' (the k8s-monitoring chart runs Helm tpl over it; write << >>)")
    m = re.search(r'stage\.template \{\s*source\s*=\s*"audit_cut"\s*template\s*=\s*string\.replace\(string\.replace\(`(.*?)`, "<<", "\\u007b\\u007b"\), ">>", "\\u007d\\u007d"\)\s*\}\s*stage\.output \{\s*source\s*=\s*"audit_cut"\s*\}', proc, flags=re.S)
    if not m or proc.count("stage.template {") != 1 or proc.count("stage.output {") != 1:
        err('needs exactly one stage.template (source "audit_cut", << >> replaced by string.replace) followed by stage.output (source "audit_cut")')
        return
    code = re.sub(r"`.*?`", "``", re.sub(r"^\s*//.*$", "", proc, flags=re.M), flags=re.S)
    stages = re.findall(r"\bstage\.\w+", code)
    if stages != STAGES:
        err(f"the audit process stages must be exactly {STAGES}, got {stages}")
    last_drop = proc.rfind("stage.drop {")
    if not last_drop < proc.index("stage.template {") < proc.index("stage.static_labels {"):
        err("the cut must run after every stage.drop (the drops read the untouched line)")
    acts, outside = actions(m.group(1))
    if outside.strip() or "<<" in outside:
        err("every action must be written <<- ... ->> with nothing but whitespace between, or untouched lines get rewritten")
    top = [a for d, a in acts if d == 0 and a != "end"]
    guard = [re.fullmatch(r"if gt \(len \.Entry\) (\d+)", a) for a in top if not a.startswith("define ")]
    if len(guard) != 1 or not guard[0] or any(d == 1 and a.startswith("else") for d, a in acts):
        err("only the defines and one 'if gt (len .Entry) N' without else may be at top level (shorter lines stay byte-identical)")
    elif not 16384 <= int(guard[0].group(1)) <= LOKI_MAX_LINE // 2:
        err(f"threshold must be between 16384 and {LOKI_MAX_LINE // 2} (well below Loki's {LOKI_MAX_LINE}), got {guard[0].group(1)}")
    silent = r"(define|if|else|end|range|template|/\*)\b.*|/\*.*\*/|\$\w+ :?= .*"
    printing = [(d, a) for d, a in acts if not re.fullmatch(silent, a, flags=re.S)]
    if [a for _, a in printing] != ["toRawJson $e"]:
        err(f"the template may print only toRawJson of the event (valid JSON, nothing unescaped), got {[a for _, a in printing]}")
        return
    mark = [(d, a) for d, a in acts if a.startswith('$_ := set $e "narwhalTruncated" ')]
    if (len(mark) != 1 or mark[0][0] != printing[0][0]
            or mark[0][1] != '$_ := set $e "narwhalTruncated" (dict "originalBytes" (len .Entry) "cutFields" (sortAlpha (keys (get $mark "cut"))) "droppedFrom" (sortAlpha (keys (get $mark "from"))) "droppedKeys" (sortAlpha (keys (get $mark "keys"))) "groupCounts" (get $mark "counts"))'):
        err("a cut line must always carry the top-level narwhalTruncated mark (originalBytes, cutFields, droppedFrom, droppedKeys, groupCounts)")
    body = [a for _, a in acts]
    kept = 'template "keep" (list $e (list ' + " ".join(f'"{f}"' for f in KEPT_FIELDS) + ') $mark "event")'
    if kept not in body:
        err(f"the rebuilt event must keep exactly {KEPT_FIELDS}")

    caps = {(mm.group(1), mm.group(2)): int(mm.group(3)) for a in body
            if (mm := re.fullmatch(r'template "cut" \(list (\$\w+) (\S+) (\d+) \$mark .*\)', a, flags=re.S))}
    want = {
        ("$e", '"auditID"'): "maxShortString", ("$e", '"requestURI"'): "maxRequestUri", ("$e", '"verb"'): "maxShortString",
        ("$e", '"userAgent"'): "maxUserAgent", ("$u", '"username"'): "maxUsername", ("$ref", "$k"): "maxShortString",
        ("$ann", '"authorization.k8s.io/reason"'): "maxAnnotationValue", ("$ann", '"authorization.k8s.io/decision"'): "maxAnnotationValue",
    }
    for key, name in want.items():
        if not portal.get(name, 1 << 30) < caps.get(key, 0) <= 16384:
            err(f"cap of {key[1]} must be above the portal's {name} (so the portal marks the cut) and at most 16384, got {caps.get(key)}")
    group = [int(mm.group(1)) for i, a in enumerate(body) if (mm := re.fullmatch(r"if gt \(len \$s\) (\d+)", a)) and "$changed = true" in body[i + 1:i + 3]]
    count = [int(mm.group(1)) for a in body if (mm := re.fullmatch(r"\$all = slice \$all 0 (\d+)", a))]
    if len(group) != 1 or not portal.get("maxShortString", 1 << 30) < group[0] <= 1024 or len(count) != 1 or not portal.get("maxGroups", 1 << 30) < count[0] <= 128:
        err(f"group names and group count must be capped above the portal's caps, got {group} and {count}")
    if (f"$admins := {ADMIN_GROUPS[1:-1]}" not in body and f"$admins := {ADMIN_GROUPS[1:-1].strip()}" not in body) or "if has $a $g" not in body or "$all := concat $admin $system $other" not in body:
        err("a cut group list must keep the administrator groups first")
    if '$_ := set $e "sourceIPs" (append (slice $ips 0 16) (last $ips))' not in body or "if gt (len $ips) 17" not in body:
        err("sourceIPs must be cut to the first 16 plus the last one (the connecting peer)")
    bound = [int(mm.group(1)) for a in body if (mm := re.fullmatch(r"if gt \(len \(toRawJson \$e\)\) (\d+)", a))]
    if len(bound) != 1 or not 0 < bound[0] <= LOKI_MAX_LINE - 32768 or '$_ := set $u "groups" (slice $g 0 8)' not in body:
        err(f"the rebuilt line needs the hard size bound below {LOKI_MAX_LINE} that shortens the group lists to 8")


def check(t: dict[str, str]) -> list[str]:
    errors: list[str] = []
    m = re.search(r"- name: audit-log-path\n\s+value: (\S+)", t["init"])
    audit_path = m.group(1) if m else ""
    if not audit_path.startswith("/var/log/"):
        errors.append(f"{INIT}: audit-log-path must exist and live under /var/log (the Alloy DaemonSet's read-only hostPath), got {audit_path!r}")

    policy_levels(t["init"], INIT, errors)
    policy_levels(t["join"], JOIN, errors)

    gitops, boot = values_object(t["gitops"]), boot_values(t["boot"])
    portal = {k: eval_cap(v) for k, v in re.findall(r"^\s+(max\w+): ([\d_* ]+),", t["parser"], flags=re.M)}
    if "maxRequestUri" not in portal:
        errors.append(f"{PARSER}: K8S_AUDIT_LIMITS not readable (D-1155-CUT compares the pipeline caps with it)")
    blocks_by_label: dict[str, dict[str, str]] = {}
    for label, vals in ((K8SMON, gitops), (MON_SH, boot)):
        col = collector(vals)
        presets = col.get("presets") or []
        for need in ("daemonset", "filesystem-log-reader"):
            if need not in presets:
                errors.append(f"{label}: collectors.alloy-logs.presets must keep {need!r} (read-only /var/log on every node), got {presets}")
        alloy = col.get("alloy") or {}
        for sect in ("mounts", "volumes"):
            if "varlog" in str(alloy.get(sect)) or "/var/log" in str(alloy.get(sect)) or "/var/log" in str((col.get("controller") or {}).get(sect)):
                errors.append(f"{label}: collectors.alloy-logs must not override the /var/log mount ({sect}); the preset's mount is read-only")
        if (col.get("controller") or {}).get("type") not in (None, "daemonset"):
            errors.append(f"{label}: alloy-logs controller must stay a DaemonSet")
        extra = col.get("extraConfig") or ""
        blocks = audit_blocks(extra)
        blocks_by_label[label] = blocks
        if set(blocks) != {"local.file_match", "loki.source.file", "loki.process"}:
            errors.append(f"{label}: extraConfig must define local.file_match, loki.source.file and loki.process named kube_apiserver_audit, got {sorted(blocks)}")
            continue
        fm = blocks["local.file_match"]
        targets = re.search(r"path_targets\s*=\s*\[\{(.*?)\}\]", fm, flags=re.S)
        pairs = re.findall(r'"([^"]+)"\s*=\s*"([^"]*)"', targets.group(1)) if targets else []
        if dict(pairs) != {"__path__": audit_path, "job": JOB} or len(pairs) != 2:
            errors.append(f"{label}: file_match path_targets must be exactly __path__={audit_path} + job={JOB}, got {pairs}")
        src = blocks["loki.source.file"]
        if "local.file_match.kube_apiserver_audit.targets" not in src or "loki.process.kube_apiserver_audit.receiver" not in src:
            errors.append(f"{label}: loki.source.file must read the audit file_match and forward only to loki.process.kube_apiserver_audit")
        if not re.search(r"tail_from_end\s*=\s*true", src):
            errors.append(f"{label}: loki.source.file must keep tail_from_end = true (no historical replay on restart)")
        proc = blocks["loki.process"]
        json_blocks = re.findall(r"stage\.json \{(.*?)\n\s*\}\n\s*\}", proc, flags=re.S)
        if len(re.findall(r"stage\.json \{", proc)) != 1 or len(json_blocks) != 1:
            errors.append(f"{label}: audit loki.process must have exactly one stage.json (top-level key extract from the log line)")
        else:
            exp = dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', json_blocks[0]))
            if not re.search(r"^\s*drop_malformed\s*=\s*true\s*$", json_blocks[0], flags=re.M):
                errors.append(f"{label}: stage.json must set drop_malformed = true (a non-JSON line must not skip the body drops)")
            if exp != EXPECTED_JSON or re.search(r"\bsource\s*=", json_blocks[0]):
                errors.append(f"{label}: stage.json must extract exactly {EXPECTED_JSON} from the log line itself (no source), got {exp}")
        drops = []
        for body in re.findall(r"stage\.drop \{(.*?)\n\s*\}", proc, flags=re.S):
            kv = dict(re.findall(r'(\w+)\s*=\s*"((?:[^"\\]|\\.)*)"', body))
            drops.append((kv.get("source", ""), kv.get("expression", ""), kv.get("drop_counter_reason", "")) if set(kv) <= {"source", "expression", "drop_counter_reason"} else ("?", str(sorted(kv)), ""))
        if drops != EXPECTED_DROPS:
            errors.append(f"{label}: audit loki.process drops must be exactly {EXPECTED_DROPS} (top-level body keys via extracted value, then lease noise; never a whole-line regex), got {drops}")
        lease = [d for d in drops if d[2] == "audit_lease_noise"]
        for _src, expr, _reason in lease:
            if not expr.startswith("^update;leases;") or not expr.endswith("$"):
                errors.append(f"{label}: every lease drop must be anchored and update-only (^update;leases;...$), got {expr!r}")
            if re.search(r"serviceaccount:[^;|)]*\.[+*]", expr) or re.search(r"serviceaccount:[^;]*[+*]", expr):
                errors.append(f"{label}: a service-account part of a lease drop must name accounts in full, never a wildcard, got {expr!r}")
        if "stage.json" in proc and "stage.drop" in proc and proc.index("stage.json") > proc.index("stage.drop"):
            errors.append(f"{label}: stage.json must run before the stage.drop stages that read its extracted values")
        if len(re.findall(r"stage\.static_labels \{", proc)) != 1 or not re.search(r'values\s*=\s*\{\s*node\s*=\s*sys\.env\("HOSTNAME"\)\s*\}', proc):
            errors.append(f"{label}: audit loki.process must add exactly one constant label, node = sys.env(\"HOSTNAME\") (the node name, as the chart's pod-log discovery uses it; one value per control-plane node)")
        if digest(proc) != PROCESS_SHA256:
            errors.append(f"{label}: D-1155-CUT audit loki.process differs from the reviewed SHA-256; before updating PROCESS_SHA256, {LOCAL_CASES}")
        check_cut(label, proc, extra, portal, errors)
        for bad in ("stage.labels", "stage.label_keep", "stage.structured_metadata", "stage.regex", "stage.replace", "stage.match", "stage.truncate"):
            if bad in proc:
                errors.append(f"{label}: audit loki.process must not use {bad} (fixed label set; lines are dropped whole or rebuilt only by the D-1155-CUT template)")
        if re.findall(r"forward_to\s*=\s*(\[[^\]]*\])", proc) != ["[loki.write.loki.receiver]"]:
            errors.append(f"{label}: audit loki.process must forward only to loki.write.loki.receiver")
    if blocks_by_label.get(K8SMON) and blocks_by_label.get(MON_SH) and blocks_by_label[K8SMON] != blocks_by_label[MON_SH]:
        errors.append(f"{K8SMON} and {MON_SH} audit blocks differ (GitOps and bootstrap must be identical)")

    if sorted(t["scan"].split()) != sorted(CONTROL_PLANE_SCRIPTS):
        errors.append(f"{AUDIT_DIR} must be created (mkdir) only by {CONTROL_PLANE_SCRIPTS} so non-control-plane nodes ship nothing, got {t['scan'].split()}")
    if 'get(input, "narwhalTruncated")' not in t["parser"] or "applyPipelineMark(input, record, truncated)" not in t["parser"]:
        errors.append(f"{PARSER}: the parser must read the narwhalTruncated mark, or a value the pipeline cut looks complete (D-1155-CUT)")
    if not re.search(r"AUDIT_EMPTY_MAX_MINUTES\s*=\s*5\b", t["reader"]) or 'unavailable("no_audit_lines")' not in t["reader"]:
        errors.append(f"{READER}: zero audit lines over a window of AUDIT_EMPTY_MAX_MINUTES = 5 or more must be unavailable(no_audit_lines), not empty")
    if f"""AUDIT_LOKI_SELECTOR = '{{job="{JOB}"}}'""" not in t["reader"]:
        errors.append(f"{READER}: AUDIT_LOKI_SELECTOR must be exactly {{job=\"{JOB}\"}}")
    if "check R457 " not in t["reg"] or "check-audit-log-pipeline.py --mutation-verify" not in t["reg"]:
        errors.append("regression-check-kakao.sh must register R457 with check-audit-log-pipeline.py --mutation-verify")
    return errors


MUTATIONS: list[tuple[str, str, str, str]] = [
    ("gitops path drift", "gitops", '"/var/log/kubernetes/audit/audit.log"', '"/var/log/kubernetes/audit/other.log"'),
    ("boot path drift", "boot", '"/var/log/kubernetes/audit/audit.log"', '"/var/log/audit.log"'),
    ("apiserver path moved", "init", "value: /var/log/kubernetes/audit/audit.log", "value: /var/log/kubernetes/audit/x.log"),
    ("apiserver path outside /var/log", "init", "value: /var/log/kubernetes/audit/audit.log", "value: /srv/audit.log"),
    ("extra label job", "gitops", '"job" = "kube-apiserver-audit" }]', '"job" = "kube-apiserver-audit", "user" = "x" }]'),
    ("job renamed", "boot", '"job" = "kube-apiserver-audit"', '"job" = "audit"'),
    ("body drop stage removed", "gitops", 'stage.drop {', 'stage.keep_unused {'),
    ("whole-line regex drop reintroduced", "gitops", 'stage.json {', 'stage.drop {\n@  expression = "\\"(request|response)Object\\":"\n@}\n@stage.json {'),
    ("request body drop source removed", "gitops", 'source              = "audit_request_object"', 'source              = ""'),
    ("response body drop reads the wrong field", "boot", 'source              = "audit_response_object"', 'source              = "audit_request_object"'),
    ("body drop expression narrowed", "boot", 'expression          = ".+"', 'expression          = "^$"'),
    ("request body json path nested", "gitops", 'audit_request_object  = "requestObject"', 'audit_request_object  = "objectRef.requestObject"'),
    ("response body json path wrong", "boot", 'audit_response_object = "responseObject"', 'audit_response_object = "response"'),
    ("json stage reads an extracted value", "gitops", 'stage.json {\n', 'stage.json {\n@  source = "x"\n'),
    ("lease drop reads another field", "boot", 'audit_resource        = "objectRef.resource"', 'audit_resource        = "verb"'),
    ("lease drop drops all leases", "gitops", 'expression          = "^update;leases;(?:', 'expression          = "^.*;leases;(?:'),
    ("lease drop ignores the user", "boot", 'source              = "audit_verb,audit_resource,audit_ns,audit_user"', 'source              = "audit_verb,audit_resource,audit_ns"'),
    ("lease drop unanchored at the end", "gitops", 'istio-system:istiod)$"', 'istio-system:istiod)"'),
    ("lease drop widened to every system user", "boot", '^update;leases;(?:kube-node-lease;system:node:[a-z0-9.-]+|', '^update;leases;(?:kube-node-lease;system:.+|'),
    ("lease drop wildcard service account", "gitops", 'kube-system;system:serviceaccount:platform-system:(?:cert-manager|cert-manager-cainjector)', 'kube-system;system:serviceaccount:kube-system:.+'),
    ("lease drop kube-system wildcard service account (cilium-operator)", "boot", 'kube-system;system:serviceaccount:kube-system:(?:csi-nfs-controller-sa|cilium-operator)', 'kube-system;system:serviceaccount:kube-system:.*'),
    ("lease drop wildcard service account (bootstrap)", "boot", 'monitoring;system:serviceaccount:monitoring:k8s-monitoring-alloy-operator', 'monitoring;system:serviceaccount:monitoring:.*'),
    ("lease drop verb condition removed", "gitops", '"^update;leases;(?:', '"^[a-z]+;leases;(?:'),
    ("lease drop verb source removed", "boot", 'source              = "audit_verb,audit_resource,audit_ns,audit_user"', 'source              = "audit_resource,audit_ns,audit_user"'),
    ("lease drop namespace pin removed", "gitops", 'platform-system;system:serviceaccount:platform-system:(?:kyverno', '[a-z-]+;system:serviceaccount:platform-system:(?:kyverno'),
    ("lease drop namespace source removed", "boot", 'source              = "audit_verb,audit_resource,audit_ns,audit_user"', 'source              = "audit_verb,audit_resource,audit_user"'),
    ("lease drop allowlist entry added", "gitops", 'istio-system;system:serviceaccount:istio-system:istiod)$"', 'istio-system;system:serviceaccount:istio-system:istiod|default;system:serviceaccount:default:x)$"'),
    ("kube-vip lease name pin removed", "boot", 'kube-system;plndr-cp-lock;kubernetes-admin$', 'kube-system;[a-z-]+;kubernetes-admin$'),
    ("kube-vip name source removed", "gitops", 'source              = "audit_verb,audit_resource,audit_ns,audit_name,audit_user"', 'source              = "audit_verb,audit_resource,audit_ns,audit_user"'),
    ("namespace extract path wrong", "gitops", 'audit_ns              = "objectRef.namespace"', 'audit_ns              = "namespace"'),
    ("verb extract path wrong", "boot", 'audit_verb            = "verb"', 'audit_verb            = "requestURI"'),
    ("user extract path wrong", "boot", 'audit_user            = "user.username"', 'audit_user            = "user"'),
    ("malformed lines kept", "gitops", "drop_malformed = true", "drop_malformed = false"),
    ("drop_malformed removed", "boot", "drop_malformed = true", ""),
    ("lease drop reason changed", "gitops", 'drop_counter_reason = "audit_lease_noise"', 'drop_counter_reason = "audit_body"'),
    ("lease drop widened to every line", "boot", 'expression          = "' + LEASE_EXPR + '"', 'expression          = ".+"'),
    ("node label removed", "gitops", 'values = { node = sys.env("HOSTNAME") }', 'values = {}'),
    ("node label from a different env", "boot", 'values = { node = sys.env("HOSTNAME") }', 'values = { node = sys.env("NODE_NAME") }'),
    ("node label from the pod name", "gitops", 'values = { node = sys.env("HOSTNAME") }', 'values = { node = sys.env("POD_NAME") }'),
    ("user promoted to label", "gitops", 'stage.drop {', 'stage.labels { values = { user = "" } }\n@  stage.drop {'),
    ("structured metadata added", "boot", 'stage.drop {', 'stage.structured_metadata { values = { verb = "" } }\n@  stage.drop {'),
    ("forward bypasses process", "gitops", "forward_to    = [loki.process.kube_apiserver_audit.receiver]", "forward_to    = [loki.write.loki.receiver]"),
    ("process forwards elsewhere", "boot", "forward_to = [loki.write.loki.receiver]", "forward_to = [loki.write.loki.receiver, loki.echo.x.receiver]"),
    ("replay from start", "gitops", "tail_from_end = true", "tail_from_end = false"),
    ("read-only preset dropped", "gitops", "presets: [small, daemonset, filesystem-log-reader]", "presets: [small, daemonset]"),
    ("daemonset preset dropped", "boot", "presets: [small, daemonset, filesystem-log-reader]", "presets: [small, filesystem-log-reader]"),
    ("init policy raised", "init", "  - level: Metadata\nAUDEOF", "  - level: RequestResponse\nAUDEOF"),
    ("join policy raised", "join", "  - level: Metadata\nAUDEOF", "  - level: Request\nAUDEOF"),
    ("audit dir created by a worker script", "scan", INIT, "scripts/cluster/03-join-worker.sh"),
    ("audit dir created by an extra script", "scan", JOIN, JOIN + " scripts/cluster/04-worker.sh"),
    ("reader selector widened", "reader", '\'{job="kube-apiserver-audit"}\'', '\'{job=~".+"}\''),
    ("reader empty window widened", "reader", "AUDIT_EMPTY_MAX_MINUTES = 5", "AUDIT_EMPTY_MAX_MINUTES = 1440"),
    ("reader ingest gap reported empty", "reader", 'return unavailable("no_audit_lines")', 'return unavailable("empty")'),
    ("not registered", "reg", "check-audit-log-pipeline.py --mutation-verify", "check-audit-log-pipeline.py"),
    # Caught ONLY by the GitOps/bootstrap parity check: sync_period is not pinned by any per-block rule.
    ("parity-only: bootstrap block drifts from GitOps", "boot", 'sync_period  = "30s"', 'sync_period  = "31s"'),
]
CUT_MUTATIONS: list[tuple[str, str, str, str, str]] = [
    ("cut removed", "gitops", "stage.output {", "stage.unused {", "needs exactly one stage.template"),
    ("literal braces reach Helm tpl", "boot", "<<- define \"cut\" ->>", "{{- define \"cut\" -}}", "literal '{{'"),
    ("threshold at Loki's limit", "gitops", "if gt (len .Entry) 131072", "if gt (len .Entry) 262144", "threshold must be"),
    ("threshold rewrites normal lines", "boot", "if gt (len .Entry) 131072", "if gt (len .Entry) 0", "threshold must be"),
    ("else branch on the guard", "gitops", "<<- $e := fromJson .Entry ->>", "<<- else ->>\n@<<- $e := fromJson .Entry ->>", "without else"),
    ("whitespace leaks into short lines", "boot", "<<- define \"keep\" ->>", "<< define \"keep\" >>", "written <<- ... ->>"),
    ("raw line printed (unescaped)", "gitops", "<<- toRawJson $e ->>", "<<- .Entry ->>", "may print only toRawJson"),
    ("hand-built JSON printed", "boot", "<<- toRawJson $e ->>", "<<- print \"{\\\"a\\\":\" $e.auditID ->>", "may print only toRawJson"),
    ("mark removed", "gitops", "<<- $_ := set $e \"narwhalTruncated\"", "<<- $_ := set $e \"note\"", "narwhalTruncated mark"),
    ("mark only sometimes", "boot", '<<- $_ := set $e "narwhalTruncated" (dict "originalBytes" (len .Entry) "cutFields" (sortAlpha (keys (get $mark "cut"))) "droppedFrom" (sortAlpha (keys (get $mark "from"))) "droppedKeys" (sortAlpha (keys (get $mark "keys"))) "groupCounts" (get $mark "counts")) ->>', '<<- if false ->><<- $_ := set $e "narwhalTruncated" (dict "originalBytes" (len .Entry) "cutFields" (sortAlpha (keys (get $mark "cut"))) "droppedFrom" (sortAlpha (keys (get $mark "from"))) "droppedKeys" (sortAlpha (keys (get $mark "keys"))) "groupCounts" (get $mark "counts")) ->><<- end ->>', "narwhalTruncated mark"),
    ("user dropped from the rebuilt line", "gitops", '"verb" "user" "impersonatedUser"', '"verb" "impersonatedUser"', "must keep exactly"),
    ("requestURI cap below the portal's", "boot", '"requestURI" 8192', '"requestURI" 2048', "maxRequestUri"),
    ("username cap removed", "gitops", '<<- template "cut" (list $u "username"', '<<- template "nocut" (list $u "username"', 'cap of "username"'),
    ("portal requestURI cap raised past the pipeline", "parser", "maxRequestUri: 2048", "maxRequestUri: 9000", "maxRequestUri"),
    ("admin groups not kept", "boot", '$admins := list "system:masters" ', '$admins := list ', "administrator groups"),
    ("connecting peer lost", "gitops", "(last $ips))", "(first $ips))", "connecting peer"),
    ("hard size bound removed", "boot", "if gt (len (toRawJson $e)) 190000", "if false", "hard size bound"),
    ("cut before the drops", "gitops", "stage.drop {\n@  source              = \"audit_request_object\"", "stage.template {}\n@stage.drop {\n@  source              = \"audit_request_object\"", "D-1155-CUT"),
    ('edit: verb rewritten', 'gitops', '<<- toRawJson $e ->>', '<<- $_ := set $e "verb" "get" ->>\n@<<- toRawJson $e ->>', 'reviewed SHA-256'),
    ('edit: requestURI blanked', 'boot', '<<- toRawJson $e ->>', '<<- $_ := set $e "requestURI" "" ->>\n@<<- toRawJson $e ->>', 'reviewed SHA-256'),
    ('edit: username removed', 'gitops', '<<- toRawJson $e ->>', '<<- $_ := unset (get $e "user") "username" ->>\n@<<- toRawJson $e ->>', 'reviewed SHA-256'),
    ('edit: status code removed', 'boot', '<<- toRawJson $e ->>', '<<- $_ := unset (get $e "responseStatus") "code" ->>\n@<<- toRawJson $e ->>', 'reviewed SHA-256'),
    ('edit: decision removed', 'gitops', '<<- toRawJson $e ->>', '<<- $_ := unset (get $e "annotations") "authorization.k8s.io/decision" ->>\n@<<- toRawJson $e ->>', 'reviewed SHA-256'),
    ("edit: impersonatedUser skipped", "boot", '<<- if kindIs "map" (get $e $name) ->>', '<<- if and (eq $name "user") (kindIs "map" (get $e $name)) ->>', "reviewed SHA-256"),
    ("edit: sourceIPs cut mark removed", "gitops", '<<- $_ := set (get $mark "cut") "sourceIPs" true ->>', "", "reviewed SHA-256"),
    ("edit: dropped-entry mark removed", "boot", '<<- $_ := set (get (index $ 2) "from") (index $ 3) true ->>', "", "reviewed SHA-256"),
    ("edit: value cut mark removed", "gitops", '<<- $_ := set (get (index . 3) "cut") (index . 4) true ->>', "", "reviewed SHA-256"),
    ("edit: stage.pack added", "gitops", "stage.static_labels {", "stage.pack {}\n@stage.static_labels {", "stages must be exactly"),
    ("edit: stage.decolorize added", "boot", "stage.static_labels {", "stage.decolorize {}\n@stage.static_labels {", "stages must be exactly"),
    ("edit: stage.limit added", "gitops", "stage.static_labels {", "stage.limit { rate = 1\n@  burst = 1\n@  drop = true }\n@stage.static_labels {", "stages must be exactly"),
    ("edit: stage written with spaces", "boot", "stage.static_labels {", "stage . limit { rate = 1\n@  burst = 1\n@  drop = true }\n@stage.static_labels {", "reviewed SHA-256"),
    ("edit: many-extras shortcut removed", "gitops", "<<- if gt (len $x) 64 ->>", "<<- if false ->>", "reviewed SHA-256"),
    ("edit: issued-credential-id no longer kept", "boot", '"authorization.k8s.io/reason" "authentication.kubernetes.io/issued-credential-id" ->>', '"authorization.k8s.io/reason" ->>', "reviewed SHA-256"),
    ("parser ignores the pipeline mark", "parser", "applyPipelineMark(input, record, truncated)", "void 0", "narwhalTruncated mark"),
]
BLOCK_COMMENT = (("stage.drop {", "/* stage.drop {"), ("// D-1155-CUT", "*/ // D-1155-CUT"))
PARITY_ONLY = {"parity-only: bootstrap block drifts from GitOps"}


def control_plane_scan(root: Path) -> str:
    """Files outside scripts/test and the monitoring installer that mkdir the audit directory."""
    hits = set()
    for p in list((root / "scripts").rglob("*.sh")) + [root / "Vagrantfile"]:
        rel = p.relative_to(root).as_posix()
        if rel.startswith("scripts/test/") or not p.is_file():
            continue
        if any("mkdir" in l and AUDIT_DIR in l for l in p.read_text(encoding="utf-8", errors="replace").splitlines()):
            hits.add(rel)
    return " ".join(sorted(hits))


def main() -> int:
    root = Path(__file__).resolve().parents[3]
    texts = {k: (root / p).read_text(encoding="utf-8") for k, p in FILES.items()}
    texts["scan"] = control_plane_scan(root)
    errors = check(texts)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    if "--mutation-verify" in sys.argv:
        for name, key, old, new in MUTATIONS:
            mutated = copy.deepcopy(texts)
            if mutated[key].count(old) < 1:
                print(f"FAIL: mutation target not found for {name}", file=sys.stderr)
                return 1
            # "\n@" in a mutation = newline + the indentation of the line that holds `old` (YAML block scalars).
            i = mutated[key].index(old)
            ls = mutated[key].rfind("\n", 0, i) + 1
            indent = re.match(r" *", mutated[key][ls:]).group(0)
            mutated[key] = mutated[key].replace(old, new.replace("\n@", "\n" + indent), 1)
            errs = check(mutated)
            if not errs:
                print(f"FAIL: mutation not rejected: {name}", file=sys.stderr)
                return 1
            if name in PARITY_ONLY and not all(" differ " in e for e in errs):
                print(f"FAIL: {name} must be caught only by the parity check, got {errs}", file=sys.stderr)
                return 1
        for name, key, old, new, reason in CUT_MUTATIONS:
            mutated = copy.deepcopy(texts)
            old_i = old.replace("\n@", "\n")
            found = re.search("\n *".join(re.escape(p) for p in old.split("\n@")) if "\n@" in old else re.escape(old_i), mutated[key])
            if not found:
                print(f"FAIL: mutation target not found for {name}", file=sys.stderr)
                return 1
            i = found.start()
            ls = mutated[key].rfind("\n", 0, i) + 1
            indent = re.match(r" *", mutated[key][ls:]).group(0)
            mutated[key] = mutated[key][:i] + new.replace("\n@", "\n" + indent) + mutated[key][found.end():]
            errs = check(mutated)
            if not any(reason in e for e in errs):
                print(f"FAIL: mutation {name!r} not rejected for {reason!r}: {errs}", file=sys.stderr)
                return 1
        for key in ("gitops", "boot"):
            mutated = copy.deepcopy(texts)
            for old, new in BLOCK_COMMENT:
                at = mutated[key].index(old, mutated[key].index('loki.process "kube_apiserver_audit"'))
                mutated[key] = mutated[key][:at] + new + mutated[key][at + len(old):]
            if not any("reviewed SHA-256" in e for e in check(mutated)):
                print(f"FAIL: mutation not rejected: drops inside a block comment ({key})", file=sys.stderr)
                return 1
        print(f"PASS: R457 audit log pipeline pinned ({len(MUTATIONS) + len(CUT_MUTATIONS) + 2} mutations rejected)")
        return 0
    print("PASS: R457 audit log pipeline pinned")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
