#!/usr/bin/env python3
"""R395: Exact, explicit, auditable acceptance and unused-rule API/UI seam."""
import copy
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
FILES = {
    'data': 'portal/src/data/compliance-acceptance-rules.json',
    'loader': 'portal/src/lib/compliance-acceptance.ts',
    'matcher': 'portal/src/lib/compliance-accepted.ts',
    'kisa_ops': 'portal/src/lib/kisa-checks-ops.ts',
    'comp': 'portal/src/lib/compliance.ts',
    'ui': 'portal/src/components/compliance/failure-counters.tsx',
    'i18n': 'portal/src/lib/i18n.ts',
    'reg': 'scripts/test/regression-check-kakao.sh',
}


def _validate_subjects(subjects, prefix):
    errors = []
    if not isinstance(subjects, list):
        errors.append(f'{prefix}: subjects must be an explicit list')
        return errors
    for subj in subjects:
        if not isinstance(subj, dict) or set(subj) - {'kind', 'name', 'namespace'}:
            errors.append(f'{prefix}: invalid subject entry')
        elif subj.get('kind') not in ('User', 'Group', 'ServiceAccount') or not isinstance(subj.get('name'), str) or not subj['name'].strip():
            errors.append(f'{prefix}: invalid subject kind/name')
        elif subj['name'] != subj['name'].strip() or re.search(r'[*?\[\]()^$|\\]', subj['name']):
            errors.append(f'{prefix}: pattern subject name')
        elif subj['kind'] == 'ServiceAccount' and (not isinstance(subj.get('namespace'), str) or not subj['namespace'].strip() or subj['namespace'] != subj['namespace'].strip() or re.search(r'[*?\[\]()^$|\\]', subj['namespace'])):
            errors.append(f'{prefix}: ServiceAccount subject requires exact namespace')
    return errors


def check(texts):
    errors = []
    data = json.loads(texts['data'])
    seen = set()
    targets = set()
    for domain in ('configAudit', 'rbac', 'infra'):
        for rule in data[domain]:
            allowed = {'id', 'scope', 'namespace', 'kind', 'name', 'checks', 'class', 'reasonKey', 'owner', 'reviewedAt'}
            if domain == 'configAudit' and rule.get('kind') == 'RoleBinding':
                allowed = allowed | {'roleRef', 'subjects'}
            if set(rule) - allowed:
                errors.append('unknown selector or rule field')
            for field in ('id', 'scope', 'kind', 'name', 'reasonKey', 'owner', 'reviewedAt'):
                if not isinstance(rule.get(field), str) or not rule[field].strip():
                    errors.append(f'{domain}: missing {field}')
            if rule.get('id') in seen:
                errors.append('duplicate id')
            seen.add(rule.get('id'))
            ns = rule.get('namespace')
            if rule.get('scope') not in ('cluster', 'namespace') or not isinstance(ns, str):
                errors.append('invalid scope/namespace')
            elif (rule['scope'] == 'cluster') != (ns == ''):
                errors.append('scope/namespace mismatch')
            if domain == 'rbac' and (rule.get('kind'), rule.get('scope')) not in (
                    ('Role', 'namespace'), ('ClusterRole', 'cluster')):
                errors.append('RBAC kind/scope mismatch')
            if domain == 'infra' and (rule.get('kind'), rule.get('scope')) not in (
                    ('Node', 'cluster'), ('Pod', 'namespace')):
                errors.append('infra kind/scope mismatch')
            if domain == 'configAudit' and rule.get('kind') not in (
                    'Pod', 'ReplicaSet', 'DaemonSet', 'StatefulSet', 'CronJob', 'Service', 'LimitRange', 'ResourceQuota', 'Namespace', 'RoleBinding'):
                errors.append('invalid workload kind')
            if domain == 'configAudit' and rule.get('kind') == 'RoleBinding':
                role_ref = rule.get('roleRef')
                if not isinstance(role_ref, dict) or set(role_ref) != {'kind', 'name'} or role_ref.get('kind') not in ('Role', 'ClusterRole') or not isinstance(role_ref.get('name'), str) or not role_ref['name'].strip() or role_ref['name'] != role_ref['name'].strip() or re.search(r'[*?\[\]()^$|\\]', role_ref['name']):
                    errors.append('configAudit RoleBinding requires exact roleRef')
                if not isinstance(rule.get('subjects'), list) or len(rule['subjects']) == 0:
                    errors.append('configAudit RoleBinding requires non-empty exact subjects')
                errors.extend(_validate_subjects(rule.get('subjects'), 'configAudit RoleBinding'))
            for field in ('name', 'namespace'):
                value = rule.get(field, '')
                if value != value.strip() or re.search(r'[*?\[\]()^$|\\]', value):
                    errors.append('pattern target')
            if not re.fullmatch(r'\d{4}-\d{2}-\d{2}', rule.get('reviewedAt', '')):
                errors.append('missing review date')
            checks = rule.get('checks')
            if not isinstance(checks, list) or not checks:
                errors.append('checks must be explicit and nonempty')
            else:
                for cid in checks:
                    if not isinstance(cid, str) or not re.fullmatch(r'(KSV\d{3}|KCV\d{4})', cid):
                        errors.append('invalid check ID')
                    target = (domain, rule.get('scope'), ns, rule.get('kind'), rule.get('name'), cid)
                    if target in targets:
                        errors.append('overlapping target/check')
                    targets.add(target)
            reason = re.escape(rule.get('reasonKey', ''))
            if len(re.findall(r'"' + reason + r'": "[^"\n]+"', texts['i18n'])) != 2:
                errors.append('missing bilingual reason')
            paths = re.findall(r'(?:gitops|scripts|portal)/[\w./-]+', rule.get('owner', ''))
            if not paths or any(not (ROOT / path).is_file() for path in paths):
                errors.append('owner must identify existing repo pin/source')

    binding_rules = data.get('rbacBindings')
    if not isinstance(binding_rules, list) or len(binding_rules) < 45:
        errors.append('rbacBindings must list >= 45 explicit binding rules')
    else:
        allowed_binding_fields = {
            'id', 'scope', 'namespace', 'kind', 'name', 'roleRefKind', 'roleRefName',
            'requireBootstrapMetadata', 'checks', 'subjects', 'class', 'reasonKey', 'owner', 'reviewedAt',
        }
        for rule in binding_rules:
            if set(rule) - allowed_binding_fields:
                errors.append('rbacBindings: unknown selector or rule field')
            for field in ('id', 'scope', 'kind', 'name', 'roleRefKind', 'roleRefName', 'reasonKey', 'owner', 'reviewedAt'):
                if not isinstance(rule.get(field), str) or not rule[field].strip():
                    errors.append(f'rbacBindings: missing {field}')
            if rule.get('id') in seen:
                errors.append('rbacBindings: duplicate id')
            seen.add(rule.get('id'))
            ns = rule.get('namespace')
            if rule.get('scope') not in ('cluster', 'namespace') or not isinstance(ns, str):
                errors.append('rbacBindings: invalid scope/namespace')
            elif (rule['scope'] == 'cluster') != (ns == ''):
                errors.append('rbacBindings: scope/namespace mismatch')
            if (rule.get('kind'), rule.get('scope')) not in (('ClusterRoleBinding', 'cluster'), ('RoleBinding', 'namespace')):
                errors.append('rbacBindings: kind/scope mismatch')
            if rule.get('roleRefKind') not in ('ClusterRole', 'Role'):
                errors.append('rbacBindings: invalid roleRefKind')
            for field in ('name', 'namespace', 'roleRefName'):
                value = rule.get(field, '')
                if value != value.strip() or re.search(r'[*?\[\]()^$|\\]', value):
                    errors.append('rbacBindings: pattern target')
            if not isinstance(rule.get('requireBootstrapMetadata'), bool):
                errors.append('rbacBindings: requireBootstrapMetadata must be boolean')
            elif rule.get('requireBootstrapMetadata') is False:
                if not isinstance(rule.get('subjects'), list) or len(rule['subjects']) == 0:
                    errors.append('rbacBindings: requireBootstrapMetadata=false requires non-empty exact subjects')
                if rule.get('reasonKey') == 'compliance.acceptedReason.verifiedBootstrap':
                    errors.append('rbacBindings: verifiedBootstrap rule must set requireBootstrapMetadata=true')
            if not re.fullmatch(r'\d{4}-\d{2}-\d{2}', rule.get('reviewedAt', '')):
                errors.append('rbacBindings: missing review date')
            checks = rule.get('checks')
            if not isinstance(checks, list) or not checks:
                errors.append('rbacBindings: checks must be explicit and nonempty')
            else:
                for cid in checks:
                    if not isinstance(cid, str) or not re.fullmatch(r'(KSV\d{3}|KCV\d{4})', cid):
                        errors.append('rbacBindings: invalid check ID')
            subjects = rule.get('subjects')
            errors.extend(_validate_subjects(subjects, 'rbacBindings'))
            reason = re.escape(rule.get('reasonKey', ''))
            if len(re.findall(r'"' + reason + r'": "[^"\n]+"', texts['i18n'])) != 2:
                errors.append('rbacBindings: missing bilingual reason')
            paths = re.findall(r'(?:gitops|scripts|portal)/[\w./-]+', rule.get('owner', ''))
            if not paths or any(not (ROOT / path).is_file() for path in paths):
                errors.append('rbacBindings: owner must identify existing repo pin/source')
    required = {
        'matcher': [
            'if (kind === "ReplicaSet" && deploymentOwners === undefined) return null',
            'configRuleIndex.get(`${scope}\\0${namespace}\\0${kind}\\0${normalizedName}`)',
            'if (!liveBinding || !rule.roleRef || !rule.subjects) continue',
            'if (liveBinding.roleRefKind !== rule.roleRef.kind || liveBinding.roleRefName !== rule.roleRef.name)',
            'if (!subjectsMatchExact(rule.subjects, liveBinding.subjects))',
            'rbacRuleIndex.get(`${scope}\\0${namespace}\\0${kind}\\0${roleName}`)',
            'if (!Array.isArray(binding.subjects) || !Array.isArray(binding.checkIds) || binding.checkIds.length === 0)',
            '`${scope}\\0${binding.namespace}\\0${binding.kind}\\0${binding.name}\\0${binding.roleRefKind}\\0${binding.roleRefName}`',
            'bootstrapping !== "rbac-defaults" || autoupdate !== "true"',
            'if (!subjectsMatchExact(rule.subjects, binding.subjects))',
            'if (!normalizedChecks.every((cid) => rule.checks.has(cid)))',
            'if (binding.requireBootstrapRule && !rule.requireBootstrapMetadata)',
        ],
        'loader': [
            'reason: common.reason',
            'owner: raw.owner',
            'reviewedAt: raw.reviewedAt',
            'if (subjects.length === 0)',
            '`${rule.scope}\\0${rule.namespace}\\0${rule.kind}\\0${rule.name}\\0${rule.roleRefKind}\\0${rule.roleRefName}`',
            'if (!Array.isArray(raw.checks) || raw.checks.length === 0)',
            'if (!raw.requireBootstrapMetadata && subjects.length === 0)',
        ],
        'kisa_ops': [
            'if (triggeredCheckIds.length === 0) return false',
            'triggeredCheckIds.every((cid) => matchRbacException(name, cid, roleNs, kind) !== null)',
        ],
        'comp': ['unusedAcceptanceRules = findUnusedAcceptanceRules(',
                 'unusedAcceptanceRuleCount: unusedAcceptanceRules.length',
                 'for (const id of classified.matchedRuleIds) matchedRuleIds.add(id)',
                 'rbac: rbacRes.status === "fulfilled"',
                 'tryComplianceK8sListPaged<RawClusterRoleBinding>("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings")',
                 'tryComplianceK8sListPaged<RawRbacBinding>("/apis/rbac.authorization.k8s.io/v1/rolebindings")',
                 'if (kind !== "RoleBinding" || !rbMap) return null',
                 'if (resolved.kind === "ClusterRoleBinding" && resolved.namespace === "")',
                 'if (!crbMap) return { status: "actionable" }',
                 'if (!liveBinding) return { status: "actionable" }',
                 'matchRbacBindingException({'],
        'ui': ['summary.unusedAcceptanceRuleCount', 'summary.unusedAcceptanceRules.map',
               '{rule.id}', '{rule.kind}/{rule.name}', 'compliance.summary.unusedRulesHint'],
        'reg': ['check R395 ', 'check-portal-exact-acceptance.py --mutation-verify'],
    }
    for key, needles in required.items():
        for needle in needles:
            if needle not in texts[key]:
                errors.append(f'{key}: missing {needle}')
    for name in ('matchConfigAuditException', 'matchRbacException', 'matchInfraException'):
        body = texts['matcher'].split('export function '+name, 1)[1].split('\nexport ', 1)[0]
        pre_lookup = body.split('const rules =', 1)[0]
        pre_lookup = re.sub(r'//[^\n]*|/\*[\s\S]*?\*/', '', pre_lookup)
        if re.search(r'\breturn\s+(?!null\b)', pre_lookup):
            errors.append(f'{name}: acceptance bypasses exact lookup')
        if name == 'matchRbacException' and 'rbacRuleIndex.get(`${scope}\\0${namespace}\\0${kind}\\0${roleName}`)' not in body:
            errors.append(f'{name}: missing kind in rbacRuleIndex lookup')
        if name == 'matchInfraException':
            for selector in ('rule.kind === kind', 'rule.namespace === namespace'):
                if selector not in body:
                    errors.append(f'{name}: missing {selector}')
        if 'rule.checks.has(normalizedCheck)' not in body:
            errors.append(f'{name}: no explicit check membership')
        if re.search(r'\.(?:includes|startsWith|endsWith|test|exec|match)\(', body):
            errors.append(f'{name}: pattern acceptance')
    for key in ('comp', 'matcher'):
        # D-P2-1: Reject blanket paths even when a new exact table also exists.
        code = re.sub(r'//[^\n]*|/\*[\s\S]*?\*/', '', texts[key])
        if re.search(r'\b(?:SYSTEM_NAMESPACES|UPSTREAM_RBAC_ROLE_PATTERNS|isBuiltInRbacRole|isSystemNamespace)\b', code):
            errors.append('blanket acceptance')
    return errors


def main():
    texts = {k: (ROOT / p).read_text() for k, p in FILES.items()}
    errors = check(texts)
    if errors:
        print('\n'.join(errors), file=sys.stderr)
        return 1
    mutations = []
    for field in ('id', 'scope', 'namespace', 'kind', 'name', 'checks', 'reasonKey', 'owner', 'reviewedAt'):
        data = json.loads(texts['data'])
        del data['configAudit'][0][field]
        mutations.append((f'missing {field}', 'data', json.dumps(data)))
    for field, value in (('name', 'cilium*'), ('namespace', '*'), ('checks', ['*'])):
        data = json.loads(texts['data'])
        data['configAudit'][0][field] = value
        mutations.append((f'wildcard {field}', 'data', json.dumps(data)))
    data_bad_kind = json.loads(texts['data'])
    data_bad_kind['configAudit'][0]['kind'] = 'ClusterRoleBinding'
    mutations.append(('configAudit invalid kind ClusterRoleBinding', 'data', json.dumps(data_bad_kind)))
    for selector in ('namePrefix', 'labels', 'nameRegex'):
        data = json.loads(texts['data'])
        data['rbac'][0][selector] = 'system:'
        mutations.append((f'forbidden {selector}', 'data', json.dumps(data)))
    for field in ('checks', 'subjects'):
        data = json.loads(texts['data'])
        del data['rbacBindings'][0][field]
        mutations.append((f'rbacBindings missing {field}', 'data', json.dumps(data)))
    data_noboot = json.loads(texts['data'])
    data_noboot['rbacBindings'][0]['requireBootstrapMetadata'] = False
    mutations.append(('rbacBindings drop requireBootstrapMetadata on verifiedBootstrap', 'data', json.dumps(data_noboot)))
    data_false_nosubj = json.loads(texts['data'])
    non_boot = next(r for r in data_false_nosubj['rbacBindings'] if r.get('requireBootstrapMetadata') is False)
    non_boot['subjects'] = []
    mutations.append(('rbacBindings requireBootstrapMetadata=false without exact subjects', 'data', json.dumps(data_false_nosubj)))
    data_false_wildsubj = json.loads(texts['data'])
    non_boot_w = next(r for r in data_false_wildsubj['rbacBindings'] if r.get('requireBootstrapMetadata') is False)
    non_boot_w['subjects'][0]['name'] = 'kubeadm:*'
    mutations.append(('rbacBindings requireBootstrapMetadata=false wildcard subject', 'data', json.dumps(data_false_wildsubj)))
    data_rb_noref = json.loads(texts['data'])
    rb_rule = next(r for r in data_rb_noref['configAudit'] if r.get('kind') == 'RoleBinding')
    del rb_rule['roleRef']
    mutations.append(('configAudit RoleBinding missing roleRef', 'data', json.dumps(data_rb_noref)))
    data_rb_nosubj = json.loads(texts['data'])
    rb_rule_s = next(r for r in data_rb_nosubj['configAudit'] if r.get('kind') == 'RoleBinding')
    rb_rule_s['subjects'] = []
    mutations.append(('configAudit RoleBinding empty subjects', 'data', json.dumps(data_rb_nosubj)))
    data_rb_wildsubj = json.loads(texts['data'])
    rb_rule_w = next(r for r in data_rb_wildsubj['configAudit'] if r.get('kind') == 'RoleBinding')
    rb_rule_w['subjects'][0]['name'] = 'system:*'
    mutations.append(('configAudit RoleBinding wildcard subject', 'data', json.dumps(data_rb_wildsubj)))
    data_non_rb = json.loads(texts['data'])
    data_non_rb['configAudit'][0]['subjects'] = [{'kind': 'User', 'name': 'x'}]
    mutations.append(('configAudit non-RoleBinding forbidden subjects field', 'data', json.dumps(data_non_rb)))
    for field, value in (('name', 'kube-controller-manager-*'), ('kind', 'Deployment'), ('namePrefix', 'kube-')):
        data = json.loads(texts['data'])
        data['infra'][0][field] = value
        mutations.append((f'infra invalid {field}', 'data', json.dumps(data)))
    replacements = [
        ("drop infra kind", "matcher", "rule.kind === kind && ", ""),
        ("drop infra namespace", "matcher", "rule.namespace === namespace && ", ""),
        ('prefix acceptance', 'matcher', 'rule.checks.has(normalizedCheck)', 'roleName.startsWith("system:")'),
        ('regex acceptance', 'matcher', 'rule.checks.has(normalizedCheck)', '/system:/.test(roleName)'),
        ('label-only acceptance', 'matcher', 'if (kind !== "Role" && kind !== "ClusterRole") return null',
         'if (labels["kubernetes.io/bootstrapping"]) return fakeMatch;\n  if (kind !== "Role" && kind !== "ClusterRole") return null'),
        ('drop bootstrap label+annotation check in matcher', 'matcher', 'if (bootstrapping !== "rbac-defaults" || autoupdate !== "true") {', 'if (false) {'),
        ('drop requireBootstrapRule isolation in matcher', 'matcher', 'if (binding.requireBootstrapRule && !rule.requireBootstrapMetadata) {', 'if (false) {'),
        ('drop requireBootstrapMetadata=false empty-subjects guard in loader', 'loader', 'if (!raw.requireBootstrapMetadata && subjects.length === 0) {', 'if (false) {'),
        ('drop live ClusterRoleBinding fail-closed null guard in comp', 'comp', 'if (!crbMap) return { status: "actionable" }', 'if (false) return { status: "actionable" }'),
        ('drop live ClusterRoleBinding missing guard in comp', 'comp', 'if (!liveBinding) return { status: "actionable" }', 'if (false) return { status: "actionable" }'),
        ('drop binding checks restriction in matcher', 'matcher', 'if (!normalizedChecks.every((cid) => rule.checks.has(cid))) {', 'if (false) {'),
        ('drop RoleBinding live guard in matcher', 'matcher', 'if (!liveBinding || !rule.roleRef || !rule.subjects) continue', 'if (false) continue'),
        ('drop RoleBinding roleRef pin in matcher', 'matcher', 'if (liveBinding.roleRefKind !== rule.roleRef.kind || liveBinding.roleRefName !== rule.roleRef.name)', 'if (false)'),
        ('drop RoleBinding subjects pin in matcher', 'matcher', 'if (!subjectsMatchExact(rule.subjects, liveBinding.subjects))', 'if (false)'),
        ('drop RoleBinding rbMap null guard in comp', 'comp', 'if (kind !== "RoleBinding" || !rbMap) return null', 'if (kind !== "RoleBinding") return null'),
        ('drop binding subjects pin in matcher', 'matcher', 'if (!subjectsMatchExact(rule.subjects, binding.subjects)) {', 'if (false) {'),
        ('remove roleRef pin in matcher', 'matcher', '`${scope}\\0${binding.namespace}\\0${binding.kind}\\0${binding.name}\\0${binding.roleRefKind}\\0${binding.roleRefName}`', '`${scope}\\0${binding.namespace}\\0${binding.kind}\\0${binding.name}`'),
        ('remove roleRef pin in loader', 'loader', '`${rule.scope}\\0${rule.namespace}\\0${rule.kind}\\0${rule.name}\\0${rule.roleRefKind}\\0${rule.roleRefName}`', '`${rule.scope}\\0${rule.namespace}\\0${rule.kind}\\0${rule.name}`'),
        ('remove empty-checks rejection in matcher', 'matcher', ' || binding.checkIds.length === 0', ''),
        ('role check every->some in kisa-checks-ops', 'kisa_ops', 'triggeredCheckIds.every((cid) => matchRbacException(name, cid, roleNs, kind) !== null)', 'triggeredCheckIds.some((cid) => matchRbacException(name, cid, roleNs, kind) !== null)'),
        ('drop namespace', 'matcher', '${scope}\\0${namespace}\\0${kind}\\0${normalizedName}', '${scope}\\0${kind}\\0${normalizedName}'),
        ('drop kind', 'matcher', '${scope}\\0${namespace}\\0${kind}\\0${roleName}', '${scope}\\0${namespace}\\0${roleName}'),
        ('all checks', 'matcher', 'rule.checks.has(normalizedCheck)', 'true'),
        ('substring checks', 'matcher', 'rule.checks.has(normalizedCheck)', 'rule.name.includes(normalizedCheck)'),
        ('unowned RS', 'matcher', 'if (kind === "ReplicaSet" && deploymentOwners === undefined) return null', ''),
        ('summary count', 'comp', 'unusedAcceptanceRuleCount: unusedAcceptanceRules.length', ''),
        ('UI list', 'ui', 'summary.unusedAcceptanceRules.map', 'other.map'),
        ('registration', 'reg', 'check R395 ', 'check R999 '),
    ]
    for name, key, old, new in replacements:
        assert old in texts[key], name
        mutations.append((name, key, texts[key].replace(old, new, 1)))
    mutations.append(('namespace blanket', 'comp', texts['comp'] + '\nconst SYSTEM_NAMESPACES = ["kube-system"]'))
    if '--mutation-verify' in sys.argv:
        for name, key, value in mutations:
            mutated = copy.copy(texts)
            mutated[key] = value
            try:
                errs = check(mutated)
                caught = bool(errs)
            except (KeyError, TypeError):
                errs = []
                caught = True
            assert caught, f'mutation survived: {name}'
            if name == 'configAudit invalid kind ClusterRoleBinding':
                assert errs == ['invalid workload kind'], f'unexpected errors for {name}: {errs}'
        print(f'PASS: R395 exact acceptance ({len(mutations)} mutations rejected)')
    else:
        print('PASS: R395 exact acceptance')
    return 0


if __name__ == '__main__':
    sys.exit(main())
