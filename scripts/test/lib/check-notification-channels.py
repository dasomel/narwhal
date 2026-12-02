#!/usr/bin/env python3
"""R334: notification ownership/least privilege, with isolated negative fixtures."""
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
# OIDC userinfo and cluster-internal service endpoints are legitimate outside AlertmanagerConfig manifests.
ALLOWED_CLUSTER_URLS = {
    ('url', 'http://loki:3100'),
    ('url', 'http://loki:3100/loki/api/v1/push'),
    ('url', 'http://tempo:3200'),
    ('url', 'https://argocd.{{ .Values.baseDomain }}'),
    ('url', 'https://{{ .Values.webhook.url.host }}/mutate'),
    ('url', 'https://{{ .Values.webhook.url.host }}/validate'),
    ('api_url', 'https://keycloak.{{ .Values.baseDomain }}/realms/narwhal/protocol/openid-connect/userinfo'),
}


def strip_quotes(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        return val[1:-1].strip()
    return val


def check_gitops_text(rel_path: str, text: str):
    assert not RAW_RECEIVER_RE.search(text), f'raw receiver config in {rel_path}'
    assert not CRD_RECEIVER_RE.search(text), f'CRD receiver config in {rel_path}'
    assert not CREDENTIAL_KEY_RE.search(text), f'notification credential key in {rel_path}'
    is_alertmanager_manifest = rel_path == SOURCE_REL or 'AlertmanagerConfig' in text
    for match in URL_FIELD_RE.finditer(text):
        key, val = match.group(1), strip_quotes(match.group(2))
        if not val:
            continue
        if HTTP_URL_RE.match(val):
            assert not WEBHOOK_OR_CRED_HTTP_RE.match(val), f'webhook/credential URL in {rel_path}: {key}'
            if not is_alertmanager_manifest and (rel_path.endswith('/Chart.yaml') or (key, val) in ALLOWED_CLUSTER_URLS):
                continue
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
    assert etcd['serviceMonitor']['bearerTokenFile'] == ''
    assert '--set-string kubeEtcd.serviceMonitor.bearerTokenFile= ' in d['script']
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
        # Standalone URL/apiURL/api_url http(s) and secret-looking literal branches
        ('url http literal in alertmanager-config.yaml', clone(
            d, gitops_patch={OTHER_ALERT_REL: other.replace('    - name: critical', '    - name: critical\n      url: http://relay.example.com/hook', 1)}
        )),
        ('apiURL https literal in alertmanager-config.yaml', clone(
            d, gitops_patch={OTHER_ALERT_REL: other.replace('    - name: critical', '    - name: critical\n      apiURL: https://events.pagerduty.com/v2/enqueue', 1)}
        )),
        ('non-OIDC api_url https literal in prometheus-stack.yaml', clone(
            d, gitops_patch={PROM_STACK_REL: prom.replace(
                'api_url: https://keycloak.{{ .Values.baseDomain }}/realms/narwhal/protocol/openid-connect/userinfo',
                'api_url: https://hooks.example.com/notify', 1)}
        )),
        ('webhook URL in Chart.yaml', clone(
            d, gitops_patch={CHART_META_REL: chart + '\nhome: test\nurl: https://hooks.slack.com/services/T/B/X\n'}
        )),
        ('credential URL in Chart.yaml', clone(
            d, gitops_patch={CHART_META_REL: chart + '\nhome: test\nurl: https://user:secret@example.com/hook\n'}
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
        print(f'R334 PASS: {len(mutation_cases)} mutations rejected')
