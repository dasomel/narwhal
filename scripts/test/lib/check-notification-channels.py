#!/usr/bin/env python3
"""R334: notification ownership/least privilege, with isolated negative fixtures."""
import base64
import copy
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
NAME = 'narwhal-notification-channels'
LABEL = {'narwhal.io/notification-channels': 'true'}
NS = {'matchLabels': {'kubernetes.io/metadata.name': 'monitoring'}}
SOURCE_REL = 'gitops/resources/notification-channels.yaml'
OTHER_ALERT_REL = 'gitops/resources/alertmanager-config.yaml'
PROM_STACK_REL = 'gitops/charts/narwhal-apps/templates/prometheus-stack.yaml'
CHART_META_REL = 'gitops/charts/narwhal-apps/Chart.yaml'
SOURCE = ROOT / SOURCE_REL
DECISION = 'D-ALERT-INTERNAL-ONLY'

RAW_RECEIVER_KEYS = (
    'slack_configs', 'webhook_configs', 'email_configs', 'pagerduty_configs',
    'msteams_configs', 'opsgenie_configs', 'telegram_configs',
)
CRD_RECEIVER_KEYS = (
    'slackConfigs', 'webhookConfigs', 'emailConfigs', 'pagerdutyConfigs',
    'msteamsConfigs', 'opsgenieConfigs', 'telegramConfigs',
)
CREDENTIAL_KEYS = ('slack_webhook_url', 'smtp_auth_password')
RAW_RECEIVER_RE = re.compile(r'^[ \t]*(?:-[ \t]*)?(?:' + '|'.join(RAW_RECEIVER_KEYS) + r')[ \t]*:', re.M)
CRD_RECEIVER_RE = re.compile(r'^[ \t]*(?:-[ \t]*)?(?:' + '|'.join(CRD_RECEIVER_KEYS) + r')[ \t]*:', re.M)
CREDENTIAL_KEY_RE = re.compile(r'^[ \t]*(?:' + '|'.join(CREDENTIAL_KEYS) + r')[ \t]*:[ \t]*[^#\s]', re.M)
URL_FIELD_RE = re.compile(r'^[ \t]*(?:-[ \t]*)?(url|apiURL|api_url)[ \t]*:[ \t]*([^#\r\n]+)', re.M)
HTTP_URL_RE = re.compile(r'^https?://\S+', re.I)
WEBHOOK_OR_CRED_HTTP_RE = re.compile(
    r'^https?://(?:[^/\s]+:[^@\s]+@|(?:hooks\.slack\.com|(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks|'
    r'events\.pagerduty\.com|[\w.-]*webhook\.office\.com|api\.telegram\.org|api\.opsgenie\.com)(?:/|$))',
    re.I,
)
SECRET_LITERAL_RE = re.compile(
    r'^(?:xox[baprs]-\S+|(?:Bearer|Basic)[ \t]+\S+|hooks\.slack\.com/\S+|'
    r'[^\s{}]*(?:secret|token|key|password|passwd|webhook)[^\s{}]*|[A-Za-z0-9+/=_-]{20,})$',
    re.I,
)
URL_KEYS = {'url', 'apiURL', 'api_url'}
RECEIVER_KEYS = set(RAW_RECEIVER_KEYS + CRD_RECEIVER_KEYS)
RECEIVER_SENTINEL = object()


def strip_quotes(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        return val[1:-1].strip()
    return val


def alertmanager_paths(value, path=(), inherited=False):
    """Yield URL/credential pairs only below Alertmanager delivery config.

    D-R334-SCOPE: once a node is inside Alertmanager delivery config (or the whole
    notification-channels source), every descendant stays in scope.
    """
    found = inherited
    if isinstance(value, dict):
        if path and path[0] == 'stringData':
            found = True
        kind = value.get('kind')
        if kind == 'AlertmanagerConfig':
            found = True
        if any(k in value for k in ('alertmanager', 'alertmanagerSpec', 'config')) or path and path[0] == 'data' and 'alertmanager.yaml' in str(value):
            found = True
        for key, child in value.items():
            child_path = path + (str(key),)
            if key in URL_KEYS and found:
                yield key, child
            elif key in CREDENTIAL_KEYS and found:
                yield key, child
            elif key in RECEIVER_KEYS and found:
                # D-ALERT-INTERNAL-ONLY: any delivery receiver block (even empty) is rejected.
                yield key, RECEIVER_SENTINEL
            else:
                yield from alertmanager_paths(child, child_path, found)
    elif isinstance(value, list):
        for child in value:
            yield from alertmanager_paths(child, path, inherited)


EMBEDDED_AM_KEYS = {'alertmanager.yaml', 'alertmanager.yml'}
EMBEDDED_AM_KEY_RE = re.compile(r'^[ \t]*["\']?alertmanager\.ya?ml["\']?[ \t]*:')


def check_embedded_alertmanager(rel_path: str, text: str):
    """Treat an embedded alertmanager.yaml as fully in scope (no receivers, URLs or credentials)."""
    try:
        documents = list(yaml.safe_load_all(text))
    except yaml.YAMLError:
        raise AssertionError(f'unparsable embedded alertmanager.yaml in {rel_path}')
    for doc in documents:
        for key, raw in alertmanager_paths(doc, inherited=True):
            assert raw is not RECEIVER_SENTINEL, f'delivery receiver config {key} in embedded alertmanager.yaml in {rel_path}'
            val = strip_quotes(str(raw))
            assert not val or key not in CREDENTIAL_KEYS, f'committed delivery credential {key} in embedded alertmanager.yaml in {rel_path}'
            assert not (key in URL_KEYS and val), f'delivery {key} in embedded alertmanager.yaml in {rel_path}'


def find_receiver_key(value):
    """Return the first Alertmanager receiver key anywhere below value, else None."""
    if isinstance(value, dict):
        for key, child in value.items():
            if key in RECEIVER_KEYS:
                return key
            hit = find_receiver_key(child)
            if hit:
                return hit
    elif isinstance(value, list):
        for child in value:
            hit = find_receiver_key(child)
            if hit:
                return hit
    return None


def check_gitops_text(rel_path: str, text: str):
    try:
        documents = list(yaml.safe_load_all(text))
    except yaml.YAMLError:
        documents = None
    if documents is not None:
        scoped = rel_path == SOURCE_REL
        docs_to_scan = documents
        # D-R334-EMBEDDED: an Alertmanager config embedded as a Secret/ConfigMap value
        # (alertmanager.yaml / alertmanager.yml) is delivery config in any gitops file.
        for doc in documents:
            if not isinstance(doc, dict):
                continue
            for key in ('data', 'stringData'):
                if not isinstance(doc.get(key), dict):
                    continue
                for name, raw_text in doc[key].items():
                    if str(name) not in EMBEDDED_AM_KEYS:
                        continue
                    assert isinstance(raw_text, str) and raw_text.strip(), \
                        f'non-string or empty embedded {name} in {rel_path}'
                    if key == 'data' and doc.get('kind') == 'Secret':
                        try:
                            raw_text = base64.b64decode(raw_text, validate=True).decode('utf-8')
                        except (ValueError, UnicodeDecodeError):
                            raise AssertionError(f'undecodable Secret {name} in {rel_path}')
                    check_embedded_alertmanager(rel_path, raw_text)
        for doc in documents:
            if isinstance(doc, dict) and (doc.get('kind') == 'AlertmanagerConfig' or any(
                key in doc for key in ('alertmanager', 'alertmanagerSpec', 'config')
            )):
                scoped = True
        if not scoped:
            # D-R334-RECEIVER-ANYWHERE: receiver keys (slack_configs, webhookConfigs, ...) exist only
            # in Alertmanager config, so their presence anywhere in gitops/ is delivery config.
            for doc in documents:
                found_key = find_receiver_key(doc)
                assert found_key is None, f'delivery receiver config {found_key} in {rel_path}'
            return
        source_scope = rel_path == SOURCE_REL
        pairs = (pair for doc in docs_to_scan for pair in alertmanager_paths(doc, inherited=source_scope))
        for key, raw in pairs:
            assert raw is not RECEIVER_SENTINEL, f'delivery receiver config {key} in {rel_path}'
            val = strip_quotes(str(raw))
            if not val:
                continue
            assert key not in CREDENTIAL_KEYS, f'committed delivery credential {key} in {rel_path}'
            if key in URL_KEYS and HTTP_URL_RE.match(val):
                assert not WEBHOOK_OR_CRED_HTTP_RE.match(val), f'webhook/credential URL in {rel_path}: {key}'
                raise AssertionError(f'disallowed {key} http(s) URL in {rel_path}: {val}')
            assert not SECRET_LITERAL_RE.match(val), f'secret-looking {key} literal in {rel_path}'
        return

    # Helm templates may not parse as YAML; any non-comment receiver key is delivery config,
    # and an embedded alertmanager.yaml that cannot be parsed cannot be verified (fail closed).
    for line in text.splitlines():
        if line.lstrip().startswith('#'):
            continue
        assert not EMBEDDED_AM_KEY_RE.match(line), \
            f'unverifiable embedded alertmanager config in unparsable {rel_path}'
        assert not (RAW_RECEIVER_RE.search(line) or CRD_RECEIVER_RE.search(line)), \
            f'delivery receiver config in template {rel_path}: {line.strip()}'
    receiver_lines = []
    active = False
    for line in text.splitlines():
        if RAW_RECEIVER_RE.search(line) or CRD_RECEIVER_RE.search(line):
            active = True
        elif re.match(r'^[^ \t#]', line):
            active = False
        if active:
            receiver_lines.append(line)
    fallback = '\n'.join(receiver_lines)
    for match in URL_FIELD_RE.finditer(fallback):
        key, val = match.group(1), strip_quotes(match.group(2))
        if not val:
            continue
        if HTTP_URL_RE.match(val):
            assert not WEBHOOK_OR_CRED_HTTP_RE.match(val), f'webhook/credential URL in {rel_path}: {key}'
            raise AssertionError(f'disallowed {key} http(s) URL in {rel_path}: {val}')
        assert not SECRET_LITERAL_RE.match(val), f'secret-looking {key} literal in {rel_path}'


def check_source(source_text: str, gitops_texts: dict[str, str]):
    objects = list(yaml.safe_load_all(source_text))
    config = next(x for x in objects if x['kind'] == 'AlertmanagerConfig')
    assert config['spec']['route']['receiver'] == 'null'
    assert config['spec']['receivers'] == [{'name': 'null'}]
    assert DECISION in source_text
    decision_block = source_text[source_text.index(DECISION):]
    assert 'owner decision on 2026-12-02 keeps alerts cluster-internal' in decision_block
    assert 'Cost:' in decision_block and 'nobody is paged off-cluster' in decision_block
    assert (
        'Escape hatch:' in decision_block
        and 'portal /settings Notifications tab' in decision_block
        and '/api/settings/notification-channels' in decision_block
    )
    assert 'portal /alerts' not in source_text
    assert 'Secret and never commit them to Git' in decision_block
    merged = {**gitops_texts, SOURCE_REL: source_text}
    for rel_path, text in merged.items():
        check_gitops_text(rel_path, text)


def load():
    apps = list(yaml.safe_load_all(subprocess.check_output(
        ['helm', 'template', 'test', str(ROOT / 'gitops/charts/narwhal-apps')], text=True)))
    platform = list(yaml.safe_load_all(subprocess.check_output(
        ['helm', 'template', 'test', str(ROOT / 'gitops/charts/narwhal-platform')], text=True)))
    source_text = SOURCE.read_text()
    gitops_texts = {
        p.relative_to(ROOT).as_posix(): p.read_text(errors='replace')
        for p in sorted((ROOT / 'gitops').rglob('*'))
        if p.is_file()
    }
    return {
        'source': source_text,
        'gitops': gitops_texts,
        'values': next(x for x in apps if x['metadata']['name'] == 'prometheus-stack')['spec']['source']['helm']['valuesObject'],
        'app': next(x for x in apps if x['metadata']['name'] == 'notification-channels'),
        'objects': list(yaml.safe_load_all(source_text)),
        'role': next(x for x in platform if x['kind'] == 'Role' and x['metadata']['name'] == 'narwhal-portal-notification-channels'),
        'binding': next(x for x in platform if x['kind'] == 'RoleBinding' and x['metadata']['name'] == 'narwhal-portal-notification-channels'),
        'script': (ROOT / 'scripts/cluster/08-2-monitoring.sh').read_text(),
    }


def check(d):
    check_source(d['source'], d['gitops'])
    a = d['values']['alertmanager']['alertmanagerSpec']
    assert a['alertmanagerConfigSelector'] == {'matchLabels': LABEL}
    assert a['alertmanagerConfigNamespaceSelector'] == NS
    assert a['alertmanagerConfigMatcherStrategy'] == {'type': 'None'}
    etcd = d['values']['kubeEtcd']
    assert etcd['enabled'] is True
    assert etcd['service'] == {'port': 2381, 'targetPort': 2381, 'selector': {'component': 'etcd'}}
    assert etcd['serviceMonitor']['scheme'] == 'http'
    # kube-prometheus-stack 90 removed bearerTokenFile and renders a Prometheus SA token `authorization` by
    # default; etcd :2381 is plain HTTP, so the token must stay off that cleartext scrape (D-ETCD-NOAUTH).
    assert 'authorization' in etcd['serviceMonitor'] and etcd['serviceMonitor']['authorization'] is None
    assert '--set kubeEtcd.serviceMonitor.authorization=null ' in d['script']
    assert len(d['objects']) == 2
    for obj in d['objects']:
        assert obj['metadata'] == {'name': NAME, 'namespace': 'monitoring', 'labels': LABEL}
    secret, config = d['objects']
    assert secret['kind'] == 'Secret' and not secret.get('data') and not secret.get('stringData')
    assert config['kind'] == 'AlertmanagerConfig'
    assert config['spec']['route']['receiver'] == 'null'
    assert not config['spec']['route'].get('routes')
    assert config['spec']['receivers'] == [{'name': 'null'}]
    role = d['role']
    assert role['metadata']['namespace'] == 'monitoring'
    assert role['rules'] == [
        {'apiGroups': [''], 'resources': ['secrets'], 'resourceNames': [NAME], 'verbs': ['get', 'update', 'patch']},
        {'apiGroups': ['monitoring.coreos.com'], 'resources': ['alertmanagerconfigs'], 'resourceNames': [NAME], 'verbs': ['get', 'update', 'patch']},
    ]
    b = d['binding']
    assert b['metadata']['namespace'] == 'monitoring'
    assert b['roleRef'] == {'apiGroup': 'rbac.authorization.k8s.io', 'kind': 'Role', 'name': role['metadata']['name']}
    assert b['subjects'] == [{'kind': 'ServiceAccount', 'name': 'narwhal-portal', 'namespace': 'devtools'}]
    app = d['app']['spec']
    assert app['source']['directory']['include'] == 'notification-channels.yaml'
    assert app['ignoreDifferences'] == [
        {'group': '', 'kind': 'Secret', 'name': NAME, 'namespace': 'monitoring', 'jsonPointers': ['/data']},
        {'group': 'monitoring.coreos.com', 'kind': 'AlertmanagerConfig', 'name': NAME, 'namespace': 'monitoring', 'jsonPointers': ['/spec']},
    ]
    assert 'RespectIgnoreDifferences=true' in app['syncPolicy']['syncOptions']
    for key, value in [('kubeEtcd.enabled', 'true'), ('kubeEtcd.service.port', '2381'),
                       ('kubeEtcd.service.targetPort', '2381'), ('kubeEtcd.service.selector.component', 'etcd'),
                       ('kubeEtcd.serviceMonitor.scheme', 'http'),
                       ('alertmanager.alertmanagerSpec.alertmanagerConfigMatcherStrategy.type', 'None')]:
        assert f'--set {key}={value} ' in d['script']
    for key, value in [('alertmanagerConfigSelector', {'matchLabels': LABEL}), ('alertmanagerConfigNamespaceSelector', NS)]:
        match = re.search(r"--set-json 'alertmanager.alertmanagerSpec\." + key + r"=(.*?)'", d['script'])
        assert match and yaml.safe_load(match[1]) == value


def clone(d, *, source=None, gitops_patch=None):
    copied = {k: (dict(v) if k == 'gitops' else copy.deepcopy(v)) for k, v in d.items()}
    if source is not None:
        copied['source'] = source
    if gitops_patch:
        copied['gitops'].update(gitops_patch)
    return copied


def build_mutations(d) -> list[tuple[str, dict]]:
    src = d['source']
    other = d['gitops'][OTHER_ALERT_REL]
    prom = d['gitops'][PROM_STACK_REL]
    chart = d['gitops'][CHART_META_REL]
    cases: list[tuple[str, dict]] = [
        # Decision comment & null-receiver invariants on notification-channels.yaml
        ('default receiver changed', clone(d, source=src.replace("receiver: 'null'", "receiver: 'slack'", 1))),
        ('extra receiver in source', clone(d, source=src.replace("    - name: 'null'", "    - name: 'null'\n    - name: 'ops'", 1))),
        ('decision ID removed', clone(d, source=src.replace(DECISION, 'D-REMOVED', 1))),
        ('decision summary removed', clone(d, source=src.replace('owner decision on 2026-12-02 keeps alerts cluster-internal', 'alerts local', 1))),
        ('decision Cost label removed', clone(d, source=src.replace('Cost: nobody', 'Note: nobody', 1))),
        ('decision Cost detail removed', clone(d, source=src.replace('nobody is paged off-cluster', 'paged externally', 1))),
        ('decision Escape hatch label removed', clone(d, source=src.replace('Escape hatch:', 'Fallback:', 1))),
        ('decision Escape hatch settings tab removed', clone(d, source=src.replace('portal /settings Notifications tab', 'portal /routes tab', 1))),
        ('decision Escape hatch API path removed', clone(d, source=src.replace('/api/settings/notification-channels', '/api/alerts/firing', 1))),
        ('decision Escape hatch stale portal /alerts reintroduced', clone(d, source=src + '\n# stale ref: portal /alerts\n')),
        ('decision Secret wording removed', clone(d, source=src.replace('Secret and never commit them to Git', 'ConfigMap in Git', 1))),
        # SOURCE itself is scanned by the delivery-URL/credential regex loop (not skipped)
        ('delivery apiURL in notification-channels.yaml', clone(d, source=src.replace('type: Opaque', 'type: Opaque\napiURL: https://hooks.slack.com/services/T/B/X', 1))),
        # CRD camelCase webhookConfigs + url committed in another gitops file
        ('CRD webhookConfigs url in alertmanager-config.yaml', clone(
            d, gitops_patch={OTHER_ALERT_REL: other.replace('    - name: critical', '    - name: critical\n      webhookConfigs:\n        - url: https://hooks.example.com/alertmanager', 1)}
        )),
        ('embedded stringData alertmanager.yaml webhook in another file', clone(d, gitops_patch={
            'gitops/resources/am-embedded-mutation.yaml': 'apiVersion: v1\nkind: Secret\nmetadata: {name: am}\nstringData:\n  alertmanager.yaml: |\n    receivers:\n      - name: x\n        webhook_configs:\n          - url: https://hooks.example.com/x\n'
        })),
        ('embedded base64 data alertmanager.yaml webhook', clone(d, gitops_patch={
            'gitops/resources/am-embedded-b64-mutation.yaml': 'apiVersion: v1\nkind: Secret\nmetadata: {name: am}\ndata:\n  alertmanager.yaml: ' + base64.b64encode(b'receivers:\n  - name: x\n    slack_configs:\n      - api_url: https://hooks.slack.com/services/T/B/X\n').decode() + '\n'
        })),
        ('standalone flow receiver without kind in a new file', clone(d, gitops_patch={
            'gitops/resources/flow-receiver-mutation.yaml': 'spec: {receivers: [{name: x, webhookConfigs: [{url: "https://x"}]}]}\n'
        })),
        ('receiver key in an unparsable Helm template', clone(d, gitops_patch={
            'gitops/charts/narwhal-apps/templates/receiver-mutation.yaml': '{{- if .Values.x }}\nreceivers:\n  - name: x\n    slack_configs:\n      - channel: "#a"\n{{- end }}\n'
        })),
        ('embedded alertmanager.yaml with YAML-tag invalid base64', clone(d, gitops_patch={
            'gitops/resources/am-bad-b64-mutation.yaml': 'apiVersion: v1\nkind: Secret\nmetadata: {name: am}\ndata:\n  alertmanager.yaml: !!!invalid-base64!!!\n'
        })),
        ('flow webhookConfigs url', clone(d, gitops_patch={
            OTHER_ALERT_REL: other + '\nflow: {kind: AlertmanagerConfig, spec: {receivers: [{name: x, webhookConfigs: [{url: "https://x"}]}]}}\n'
        })),
        # Standalone URL/apiURL/api_url http(s) and secret-looking literal branches
        ('url http literal in alertmanager-config.yaml', clone(
            d, gitops_patch={OTHER_ALERT_REL: other.replace('    - name: critical', '    - name: critical\n      url: http://relay.example.com/hook', 1)}
        )),
        ('apiURL https literal in alertmanager-config.yaml', clone(
            d, gitops_patch={OTHER_ALERT_REL: other.replace('    - name: critical', '    - name: critical\n      apiURL: https://events.pagerduty.com/v2/enqueue', 1)}
        )),
        ('url xoxb token literal', clone(d, gitops_patch={OTHER_ALERT_REL: other + '\nurl: xoxb-12345\n'})),
        ('apiURL Bearer literal', clone(d, gitops_patch={OTHER_ALERT_REL: other + '\napiURL: "Bearer abc123"\n'})),
        ('url schemeless slack webhook literal', clone(d, gitops_patch={OTHER_ALERT_REL: other + '\nurl: hooks.slack.com/services/T/B/X\n'})),
        ('apiURL secret keyword literal', clone(d, gitops_patch={OTHER_ALERT_REL: other + '\napiURL: prod-secret\n'})),
        ('apiURL opaque token literal', clone(d, gitops_patch={OTHER_ALERT_REL: other + '\napiURL: YWJjZGVmZ2hpamtsbW5vcHFycw==\n'})),
    ]
    for key in RAW_RECEIVER_KEYS:
        cases.append((f'raw {key} key', clone(
            d, gitops_patch={OTHER_ALERT_REL: other.replace('    - name: critical', f'    - name: critical\n      {key}: []', 1)}
        )))
    for key in CRD_RECEIVER_KEYS:
        cases.append((f'CRD {key} key', clone(
            d, gitops_patch={OTHER_ALERT_REL: other.replace('    - name: critical', f'    - name: critical\n      {key}: []', 1)}
        )))
    for key in CREDENTIAL_KEYS:
        cases.append((f'credential {key} key', clone(
            d, gitops_patch={OTHER_ALERT_REL: other + f'\n{key}: set-here\n'}
        )))
    for key in ['alertmanagerConfigSelector', 'alertmanagerConfigNamespaceSelector']:
        m = clone(d)
        m['values']['alertmanager']['alertmanagerSpec'][key] = {}
        cases.append((key, m))
    m = clone(d)
    m['values']['alertmanager']['alertmanagerSpec']['alertmanagerConfigMatcherStrategy'] = {'type': 'OnNamespace'}
    cases.append(('namespace matcher', m))
    for i in range(2):
        for key, value in [('resourceNames', ['*']), ('resourceNames', []),
                           ('verbs', ['get', 'update', 'patch', 'create']),
                           ('verbs', ['get', 'update', 'patch', 'delete']),
                           ('verbs', ['get', 'update', 'patch', 'list'])]:
            m = clone(d)
            m['role']['rules'][i][key] = value
            cases.append((f'RBAC {i} {key} {value}', m))
        for key in ['name', 'namespace']:
            m = clone(d)
            del m['app']['spec']['ignoreDifferences'][i][key]
            cases.append((f'ignore scope {i} {key}', m))
        m = clone(d)
        m['app']['spec']['ignoreDifferences'][i]['jsonPointers'] = ['/metadata']
        cases.append((f'ignore pointer {i}', m))
        m = clone(d)
        m['objects'][i]['metadata']['labels'] = {}
        cases.append((f'object label {i}', m))
    m = clone(d)
    m['app']['spec']['syncPolicy']['syncOptions'].remove('RespectIgnoreDifferences=true')
    cases.append(('sync overwrite', m))
    m = clone(d)
    m['script'] = m['script'].replace('Strategy.type=None', 'Strategy.type=OnNamespace')
    cases.append(('script drift', m))
    m = clone(d)
    del m['values']['kubeEtcd']['serviceMonitor']['authorization']
    cases.append(('etcd authorization default restored (gitops)', m))
    m = clone(d)
    m['script'] = m['script'].replace('--set kubeEtcd.serviceMonitor.authorization=null ', '')
    cases.append(('etcd authorization default restored (bootstrap)', m))
    return cases


if __name__ == '__main__':
    data = load()
    check(data)
    print('R334 PASS: selectors, null-only default, no committed delivery URL/credentials, decision, scoped RBAC, Argo ownership, install parity')
    if '--mutation-verify' in sys.argv:
        mutation_cases = build_mutations(data)
        for name, mutated in mutation_cases:
            try:
                check(mutated)
            except (AssertionError, KeyError):
                pass
            else:
                raise AssertionError(f'escaped mutation: {name}')
        # Negative control: an ordinary non-Alertmanager URL elsewhere in gitops/ must stay accepted.
        check(clone(data, gitops_patch={
            'gitops/resources/grafana-datasource-negative-control.yaml':
                'apiVersion: v1\nkind: ConfigMap\nmetadata: {name: grafana-datasource}\n'
                'data: {datasource.yaml: "url: http://prometheus:9090"}\n'
        }))
        print(f'R334 PASS: {len(mutation_cases)} mutations rejected; Grafana datasource negative control accepted')
