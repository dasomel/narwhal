#!/usr/bin/env python3
"""R476 (#1001, D-1001-PHASE1-MARKER, D-1001-CILIUM-WAIT): Phase 1 completion gates Phase 2.

A Ready node says nothing about whether every Phase 1 provisioner ran: Vagrant stops at the first
failing one (03-cni-install) and 04-addons (nfs-csi StorageClass) never runs, yet up.sh started Phase 2.
Pins (1) each role's provisioner chain starts with `07-phase1-marker.sh clear` and ends with
`07-phase1-marker.sh set`, (2) the marker script's clear/set behavior, (3) up.sh's gate, run for real
against a fake `vagrant` (missing node -> reported, unreachable -> missing, all present -> empty, absent and unreachable
reported in separate lists), plus
the static wiring (Ready-without-marker re-provision, Phase 2 only when nothing is missing, fail-closed
message naming the nodes and the marker), (4) the bounded cilium wait. --mutation-verify applies each
defect once to a copy and requires the AssertionError message to match the reason that mutation declares
(a mutation caught for any other reason aborts the run).
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
VF, UP, MARK, CNI = ('Vagrantfile', 'scripts/up.sh', 'scripts/common/07-phase1-marker.sh',
                     'scripts/cluster/03-cni-install.sh')
FILES = [VF, UP, MARK, CNI]
MARKER_PATH = '/var/lib/narwhal/phase1-complete'


def block(text, start, end):
    i = text.index(start)
    return text[i:text.index(end, i)]


def entries(vf_block):
    """Every `.vm.provision` call in one define block, in order (named, typed, multi-line or not)."""
    out = []
    for e in re.split(r'(?=\.vm\.provision\b)', vf_block)[1:]:
        path = re.search(r'path:\s*"([^"]+)"', e)
        run = re.search(r'run:\s*"(\w+)"', e)
        args = re.search(r'args:\s*(\[[^\]]*\])', e)
        out.append({'path': path.group(1) if path else None, 'run': run.group(1) if run else None,
                    'args': args.group(1) if args else None})
    return out


def roles(root):
    vf = (root / VF).read_text()
    master = block(vf, 'config.vm.define "master-#{i}"', '  # Worker Nodes')
    worker = block(vf, 'config.vm.define "worker-#{i}"', '\nend')
    m1_start = master.index('      if i == 1\n        #=====')
    else_i = master.index('      else\n        #=====', m1_start)
    end_i = master.index('      end\n', else_i)
    return {
        'master-1': master[:else_i] + master[end_i:],
        'master-2+': master[:m1_start] + master[else_i:],
        'worker': worker,
    }


MARKER_SH = 'scripts/common/07-phase1-marker.sh'


def static_vagrantfile(root):
    last = {}
    for name, text in roles(root).items():
        es = entries(text)
        assert len(es) >= 4, f'{name}: provisioner chain not parsed: {es}'
        markers = [e for e in es if e['path'] == MARKER_SH]
        assert len(markers) == 2, f'{name}: marker count {len(markers)}'
        assert all(e['run'] is None for e in markers), f'{name}: marker provisioner must not carry run:'
        # run: "never" provisioners (phase2-platform) are outside the Phase 1 chain
        active = [e for e in es if e['run'] != 'never']
        assert active[0] is markers[0] and markers[0]['args'] == '["clear"]', f'{name}: first is {active[0]}'
        assert active[-1] is markers[1] and markers[1]['args'] == '["set"]', f'{name}: last is {active[-1]}'
        last[name] = active[-2]['path']
    assert last == {'master-1': 'scripts/cluster/05-nfs-quota-agent.sh',
                    'master-2+': 'scripts/cluster/10-dnsmasq.sh',
                    'worker': 'scripts/cluster/10-worker-dns.sh'}, f'last Phase 1 provisioner before set: {last}'


def marker_script(root):
    text = (root / MARK).read_text()
    assert f'PHASE1_MARKER="{MARKER_PATH}"' in text, 'marker script path'
    with tempfile.TemporaryDirectory() as tmp:
        m = Path(tmp) / 'sub' / 'phase1-complete'
        script = Path(tmp) / 'marker.sh'
        script.write_text(text.replace(MARKER_PATH, str(m)))

        def run(*a):
            return subprocess.run(['/bin/bash', str(script), *a], capture_output=True, text=True).returncode
        assert run('clear') == 0 and not m.exists(), 'clear on a clean node must succeed'
        assert run('set') == 0 and m.is_file(), 'set must write the marker'
        assert run('set') == 0 and m.is_file(), 'set is idempotent'
        assert run('clear') == 0 and not m.exists(), 'clear must remove the marker'
        assert run() == 2 and run('bogus') == 2 and not m.exists(), 'unknown mode must fail'


FAKE_VAGRANT = """#!/usr/bin/env bash
echo "$*" >> "${FAKE_LOG}"
case "$1" in
  ssh)
    case " ${FAKE_DOWN:-} " in *" $2 "*) exit 255 ;; esac
    case " ${FAKE_HAVE:-} " in *" $2 "*) echo PHASE1_MARKER_OK ;; *) echo PHASE1_MARKER_ABSENT ;; esac ;;
  provision) exit "${FAKE_PROVISION_RC:-0}" ;;
  reload) exit 0 ;;
esac
"""
FUNCS = ('node_phase1_state', 'phase1_missing_nodes', 'phase1_missing_summary', 'reprovision_running_vm', 'heal_ready_node_phase1')


def gate_behavior(root):
    up = (root / UP).read_text()
    fns = ''
    for f in FUNCS:
        m = re.search(rf'^{f}\(\) \{{.*?^\}}\n', up, re.S | re.M)
        assert m, f'{f} missing in up.sh'
        fns += m.group(0)
    assert f'PHASE1_MARKER="{MARKER_PATH}"' in up, 'up.sh marker path'
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / 'bin').mkdir()
        fake = t / 'bin' / 'vagrant'
        fake.write_text(FAKE_VAGRANT)
        fake.chmod(0o755)
        driver = t / 'driver.sh'
        driver.write_text(f'set -euo pipefail\nPHASE1_MARKER="{MARKER_PATH}"\nsay() {{ :; }}\n'
                          f'recover_dpkg() {{ :; }}\n{fns}\n"$@"\n')

        def run(*cmd, have='', down='', prov_rc=0, vms='master-1 master-2 worker-1'):
            log = t / 'log'
            log.write_text('')
            env = dict(os.environ, PATH=f'{t}/bin:{os.environ["PATH"]}', FAKE_LOG=str(log), FAKE_HAVE=have,
                       FAKE_DOWN=down, FAKE_PROVISION_RC=str(prov_rc), ALL_VMS=vms)
            p = subprocess.run(['/bin/bash', str(driver), *cmd], env=env, capture_output=True, text=True)
            assert p.returncode == 0, p.stderr
            calls = log.read_text().splitlines()
            return p.stdout, [c for c in calls if c.split()[0] in ('provision', 'reload')]

        def names(out):
            return [line.split()[0] for line in out.splitlines()]

        # three states of one node
        assert run('node_phase1_state', 'worker-1', have='worker-1')[0].strip() == 'present', 'state present'
        assert run('node_phase1_state', 'worker-1')[0].strip() == 'absent', 'state absent'
        assert run('node_phase1_state', 'worker-1', have='worker-1', down='worker-1')[0].strip() == 'unreachable', \
            'state unreachable'
        assert run('node_phase1_state', 'worker-1', have='worker-1')[1] == [], 'state probe must not provision'
        # Phase 2 gate input: absent and unreachable both count as missing (fail closed)
        full = 'master-1 master-2 worker-1'
        assert names(run('phase1_missing_nodes', have=full)[0]) == [], 'all nodes complete -> nothing missing'
        assert names(run('phase1_missing_nodes', have='master-2 worker-1')[0]) == ['master-1'], \
            'node without marker not reported'
        assert names(run('phase1_missing_nodes')[0]) == ['master-1', 'master-2', 'worker-1'], 'no marker anywhere'
        assert names(run('phase1_missing_nodes', have=full, down='worker-1')[0]) == ['worker-1'], \
            'unreachable guest must count as missing'
        assert names(run('phase1_missing_nodes', have='master-1', vms='master-1')[0]) == [], 'single topology'
        assert run('phase1_missing_nodes', have=full)[1] == [], 'the gate must not provision'
        # reprovision_running_vm: reload --provision only when provision fails
        assert run('reprovision_running_vm', 'worker-1')[1] == ['provision worker-1'], 'no reload after a good provision'
        assert run('reprovision_running_vm', 'worker-1', prov_rc=1)[1] == \
            ['provision worker-1', 'reload worker-1 --provision'], 'failed provision must fall back to reload --provision'
        # the missing list carries each node's state, and the summary keeps the two actions apart
        out = run('phase1_missing_nodes', have='worker-1', down='master-2')[0]
        assert out.splitlines() == ['master-1 absent', 'master-2 unreachable'], 'missing list must carry the state'
        summ = run('phase1_missing_summary', out.rstrip('\n'))[0].splitlines()
        assert len(summ) == 2, f'one line per state: {summ}'
        assert summ[0].startswith('absent (a Phase 1 provisioner failed') and summ[0].endswith(': master-1'), \
            f'absent list: {summ[0]}'
        assert summ[1].startswith('unreachable (SSH did not answer; NOT re-provisioned') \
            and summ[1].endswith(': master-2'), f'unreachable list: {summ[1]}'
        assert 'master-2' not in summ[0] and 'master-1' not in summ[1], 'a node must be in exactly one list'
        assert run('phase1_missing_summary', 'worker-1 unreachable')[0].count('\n') == 1, 'only the non-empty list is printed'
        # Ready-node healing: only an ANSWERING node without the marker is re-provisioned
        assert run('heal_ready_node_phase1', 'worker-1', have='worker-1')[1] == [], 'present node must be left alone'
        assert run('heal_ready_node_phase1', 'worker-1')[1] == ['provision worker-1'], \
            'absent marker must trigger exactly one provision'
        assert run('heal_ready_node_phase1', 'worker-1', down='worker-1')[1] == [], \
            'unreachable node must never be provisioned or reloaded'
        assert run('heal_ready_node_phase1', 'worker-1', have='worker-1', down='worker-1')[1] == [], \
            'unreachable node must never be provisioned or reloaded'
        assert run('heal_ready_node_phase1', 'worker-1', prov_rc=1)[1] == \
            ['provision worker-1', 'reload worker-1 --provision'], 'absent + failed provision reloads'
        ssh = (t / 'log').read_text()
        assert f'test -f {MARKER_PATH}' in ssh, 'the guest must be asked about the exact marker path'


def static_up(root):
    up = (root / UP).read_text()
    # Ready node: healing goes through heal_ready_node_phase1, never a bare skip
    loop = block(up, '  for vm in ${ALL_VMS}; do\n    state=$(vm_state', '  ready_count=')
    ready = block(loop, 'if grep -qx "${vm}" <<<"${ready_nodes}"; then', '    case "${state}" in')
    assert 'heal_ready_node_phase1 "${vm}"' in ready, 'Ready node must go through heal_ready_node_phase1'
    heal = re.search(r'^heal_ready_node_phase1\(\) \{.*?^\}\n', up, re.S | re.M).group(0)
    assert re.search(r'\n    absent\)\n.*?reprovision_running_vm "\$\{vm\}"\n      ;;', heal, re.S), \
        'absent marker must be re-provisioned'
    assert heal.count('reprovision_running_vm') == 1, 'only the absent branch may re-provision'
    # the gate: Phase 2 only when the marker is present everywhere
    assert 'p1_missing=$(phase1_missing_nodes)' in up, 'missing list never computed'
    assert 'if [ "${ready_count}" = "${EXPECTED_NODES}" ] && [ -z "${p1_missing}" ]; then' in up, \
        'Phase 2 gate must require an empty missing list'
    assert up.index('p1_missing=$(phase1_missing_nodes)') < up.index('Running Phase 2 platform provision')
    assert up.count('Running Phase 2 platform provision') == 1
    # bounded: the retry is the existing MAX_ATTEMPTS loop, with a settle delay when markers are missing
    assert 'Phase 1 marker ${PHASE1_MARKER} missing (Phase 2 blocked)' in up, \
        'settle message must name the marker and say Phase 2 is blocked'
    assert 'p1_missing=""\nattempt=1' in up, 'p1_missing must be initialised before the loop'
    # fail closed: clear message, nodes and marker named, non-zero exit, before the generic Ready error
    tail = up[up.rindex('if [ -n "${p1_missing}" ]; then\n  echo "ERROR: Phase 1 did not complete'):]
    assert 'refusing to start Phase 2' in tail and 'Missing Phase 1 marker ${PHASE1_MARKER}:' in tail, \
        'final error must name marker and nodes'
    assert tail.index('exit 1') < tail.index('did not reach ${EXPECTED_NODES} Ready nodes'), 'final error must exit 1'
    assert '$(echo ${p1_missing})' not in up, 'unquoted echo expansion of the node list'
    assert 'phase1_missing_summary "${p1_missing}"' in tail, 'final error must print the split summary'
    assert 'A Phase 1 provisioner failed on those nodes' not in up, 'final error must not blame provisioners for unreachable nodes'
    assert up.count('phase1_missing_summary "${p1_missing}"') == 2, 'settle message and final error both use the split summary'


def static_cilium(root):
    cni = (root / CNI).read_text()
    assert re.search(r'^retry\(\) \{\n  local n=1 max=5\n', cni, re.M), 'retry bound'
    assert 'return 1' in block(cni, 'retry() {', '\n}\n'), 'retry must fail closed'
    assert re.search(r'^    retry cilium status --wait --wait-duration 120s$', cni, re.M), 'bounded cilium wait'
    assert not re.search(r'^\s*cilium status --wait', cni, re.M), 'bare single-shot cilium wait'


def check(root):
    static_vagrantfile(root)
    marker_script(root)
    gate_behavior(root)
    static_up(root)
    static_cilium(root)


SET_M = '      master.vm.provision "shell", path: "scripts/common/07-phase1-marker.sh", args: ["set"]\n'
WSET = 'worker.vm.provision "shell", path: "scripts/common/07-phase1-marker.sh", args: ["set"]\n'
MCLEAR = 'master.vm.provision "shell", path: "scripts/common/07-phase1-marker.sh", args: ["clear"]'
WCLEAR = 'worker.vm.provision "shell", path: "scripts/common/07-phase1-marker.sh", args: ["clear"]'
M05 = '        master.vm.provision "shell", path: "scripts/cluster/05-nfs-quota-agent.sh",'
STATE_CMP = '[ "${st}" = present ] || echo "${vm} ${st}"'
# (name, file, old, new, substring the AssertionError message must contain)
MUTATIONS = [
    ('master clear dropped', VF, MCLEAR, '#', 'marker count'),
    ('master set dropped', VF, SET_M.strip(), '#', 'marker count'),
    ('worker set dropped', VF, WSET.strip(), '#', 'marker count'),
    ('worker clear dropped', VF, WCLEAR, '#', 'marker count'),
    ('named provisioner after master set', VF, SET_M,
     SET_M + '      master.vm.provision "late", type: "shell", path: "scripts/cluster/99-late.sh"\n', 'last is'),
    ('multi-line provisioner after worker set', VF, WSET,
     WSET + '      worker.vm.provision "shell",\n        path: "scripts/cluster/99-late.sh"\n', 'last is'),
    ('master set carries run never', VF, SET_M.rstrip('\n'), SET_M.rstrip('\n') + ', run: "never"', 'must not carry run:'),
    ('master clear carries run never', VF, MCLEAR, MCLEAR + ', run: "never"', 'must not carry run:'),
    ('worker set carries run never', VF, WSET.rstrip('\n'), WSET.rstrip('\n') + ', run: "never"', 'must not carry run:'),
    ('worker clear carries run never', VF, WCLEAR, WCLEAR + ', run: "never"', 'must not carry run:'),
    ('marker script path changed', MARK, '/var/lib/narwhal/phase1-complete', '/var/lib/narwhal/phase1-done', 'marker script path'),
    ('set does not write', MARK, "date -u '+%Y-%m-%dT%H:%M:%SZ' > \"${PHASE1_MARKER}\"", 'true', 'set must write the marker'),
    ('clear does not remove', MARK, '    rm -f "${PHASE1_MARKER}"', '    true', 'clear must remove the marker'),
    ('unknown mode accepted', MARK, '    exit 2\n', '    exit 0\n', 'unknown mode must fail'),
    ('up.sh marker path changed', UP, 'PHASE1_MARKER="/var/lib/narwhal/phase1-complete"', 'PHASE1_MARKER="/var/lib/narwhal/phase1-done"', 'up.sh marker path'),
    ('probe no longer reads the marker', UP, 'if test -f ${PHASE1_MARKER}; then', 'if true; then', 'exact marker path'),
    ('unreachable reported as absent', UP, '    *) echo unreachable ;;', '    *) echo absent ;;', 'state unreachable'),
    ('absent reported as present', UP, '    *PHASE1_MARKER_ABSENT*) echo absent ;;', '    *PHASE1_MARKER_ABSENT*) echo present ;;', 'state absent'),
    ('unreachable counted as complete', UP, STATE_CMP, '[ "${st}" != absent ] || echo "${vm} ${st}"', 'unreachable guest must count as missing'),
    ('missing list ignores a node', UP, STATE_CMP, '[ "${st}" = present ] || true', 'node without marker not reported'),
    ('present node re-provisioned', UP, '    present) ;;', '    present) reprovision_running_vm "${vm}" ;;', 'present node must be left alone'),
    ('unreachable node re-provisioned', UP, '    *) echo "  ${vm}: Ready but Phase 1 marker unreadable',
     '    *) reprovision_running_vm "${vm}"; echo "  ${vm}: Ready but Phase 1 marker unreadable', 'unreachable node must never'),
    ('absent node not re-provisioned', UP, '      reprovision_running_vm "${vm}"\n      ;;\n    *) echo "  ${vm}: Ready but',
     '      true\n      ;;\n    *) echo "  ${vm}: Ready but', 'absent marker must trigger'),
    ('Ready node skipped without healing', UP, '      heal_ready_node_phase1 "${vm}"\n      continue', '      continue', 'must go through heal_ready_node_phase1'),
    ('reprovision body gutted', UP, '  recover_dpkg "${vm}"\n  if ! vagrant provision "${vm}"; then', '  return 0\n  if ! vagrant provision "${vm}"; then', 'no reload after a good provision'),
    ('reload fallback dropped', UP, '    vagrant reload "${vm}" --provision || true', '    true', 'failed provision must fall back'),
    ('Phase 2 gate ignores the marker', UP, 'if [ "${ready_count}" = "${EXPECTED_NODES}" ] && [ -z "${p1_missing}" ]; then', 'if [ "${ready_count}" = "${EXPECTED_NODES}" ]; then', 'Phase 2 gate must require'),
    ('missing list never computed', UP, '    p1_missing=$(phase1_missing_nodes)', '    p1_missing=""', 'missing list never computed'),
    ('p1_missing not initialised', UP, 'p1_missing=""\nattempt=1', 'attempt=1', 'must be initialised'),
    ('settle message loses the nodes', UP, 'Phase 1 marker ${PHASE1_MARKER} missing (Phase 2 blocked)', 'Phase 1 not done', 'settle message must name'),
    ('final error not fail-closed', UP, '  vagrant status >&2 || true\n  exit 1\nfi\necho "ERROR: cluster did not reach', '  vagrant status >&2 || true\nfi\necho "ERROR: cluster did not reach', 'final error must exit 1'),
    ('final error loses the node list', UP, 'Missing Phase 1 marker ${PHASE1_MARKER}:', 'Missing Phase 1 marker:', 'final error must name'),
    ('summary lists unreachable as absent', UP, '      *) unreachable="${unreachable} ${vm}" ;;', '      *) absent="${absent} ${vm}" ;;', 'one line per state'),
    ('summary drops the not-re-provisioned note', UP, 'NOT re-provisioned - check the VM', 're-provisioned - check the VM', 'unreachable list'),
    ('missing list loses the state', UP, STATE_CMP, '[ "${st}" = present ] || echo "${vm}"', 'missing list must carry the state'),
    ('final error loses the split summary', UP, '  while IFS= read -r p1_line; do echo "         ${p1_line}" >&2; done < <(phase1_missing_summary "${p1_missing}")', '  echo "       ${p1_missing}" >&2', 'final error must print the split summary'),
    ('final error blames provisioners again', UP, '  echo "       For absent nodes run:', '  echo "       A Phase 1 provisioner failed on those nodes (run:', 'must not blame provisioners'),
    ('settle message loses the split summary', UP, '    while IFS= read -r p1_line; do say "    ${p1_line}"; done < <(phase1_missing_summary "${p1_missing}")', '    say "    ${p1_missing}"', 'both use the split summary'),
    ('cilium wait single shot', CNI, '    retry cilium status --wait --wait-duration 120s', '    cilium status --wait --wait-duration 120s', 'bounded cilium wait'),
    ('retry fails open', CNI, 'echo "ERROR: command failed after ${max} attempts: $*" >&2\n      return 1', 'echo "ERROR: command failed after ${max} attempts: $*" >&2\n      return 0', 'retry must fail closed'),
    ('retry unbounded', CNI, 'retry() {\n  local n=1 max=5', 'retry() {\n  local n=1 max=500', 'retry bound'),
]


def mutation_verify():
    cases = [(n, f, [(o, nw)], e) for n, f, o, nw, e in MUTATIONS] + [
        ('master-1 set moved before 05', VF,
         [(SET_M, ''),
          (M05, SET_M.replace('      m', '        m') + M05)],
         'last is')]
    for name, rel, edits, expect in cases:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            for f in FILES:
                (t / f).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / f, t / f)
            text = (t / rel).read_text()
            for old, new in edits:
                assert text.count(old) == 1, f'mutation anchor must match exactly once: {name} ({text.count(old)})'
                text = text.replace(old, new, 1)
            (t / rel).write_text(text)
            try:
                check(t)
            except AssertionError as e:
                if expect not in str(e):
                    raise SystemExit(f'MUTATION CAUGHT FOR THE WRONG REASON: {name}: wanted {expect!r}, got {str(e)[:120]!r}')
                print(f'caught: {name}: {expect}')
                continue
            raise SystemExit(f'MUTATION SURVIVED: {name}')
    print(f'PASS: {len(cases)} mutations rejected, each for its expected reason')


if __name__ == '__main__':
    check(ROOT)
    print('PASS: R476 Phase 1 marker chain, marker script, up.sh gate (fake vagrant), cilium wait bound')
    if '--mutation-verify' in sys.argv:
        mutation_verify()
