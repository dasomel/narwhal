#!/usr/bin/env python3
"""R447: pin the kubeadm static-pod manifest filename inventory (#114)."""

import argparse
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
VERIFIER = Path('scripts/verify/static-pod-manifest-check.sh')
REGRESSION = Path('scripts/test/regression-check-kakao.sh')
DOC = Path('docs/common/static-pod-manifest-protection.md')
APPROVED = ('etcd.yaml', 'kube-apiserver.yaml', 'kube-controller-manager.yaml',
            'kube-scheduler.yaml', 'kube-vip.yaml')


def check(root):
    verifier = (root / VERIFIER).read_text()
    block = verifier.split('approved_manifest_name() {', 1)[1].split('\n}', 1)[0]
    assert all(name in block for name in APPROVED), 'approved static-pod filename inventory incomplete'
    assert 'if ! approved_manifest_name "$name"; then' in verifier, 'expected inventory is not enforced'
    assert 'unapproved static-pod manifest name:' in verifier
    assert 'unknown manifest name detected' in verifier, 'verifier self-test lacks unknown-name case'
    regression = (root / REGRESSION).read_text()
    assert 'check R447 ' in regression and 'check-static-pod-inventory.py --mutation-verify' in regression
    doc = (root / DOC).read_text()
    assert 'Machine-checked manifest filename inventory' in doc
    assert all(name in doc for name in APPROVED)


def mutation_verify(root):
    original = (root / VERIFIER).read_text()
    mutations = {
        'drop kube-vip approval': ('|kube-vip.yaml)', '|unexpected.yaml)'),
        'skip expected-name enforcement': ('if ! approved_manifest_name "$name"; then', 'if approved_manifest_name "$name"; then'),
    }
    for label, (before, after) in mutations.items():
        assert original.count(before) == 1, f'{label}: mutation target is not unique'
        with tempfile.TemporaryDirectory() as temp:
            copy = Path(temp)
            shutil.copytree(root / 'scripts', copy / 'scripts')
            shutil.copytree(root / 'docs', copy / 'docs')
            (copy / REGRESSION).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / REGRESSION, copy / REGRESSION)
            mutated = original.replace(before, after, 1)
            (copy / VERIFIER).write_text(mutated)
            try:
                check(copy)
            except AssertionError as error:
                expected = ('approved static-pod filename inventory incomplete' if label.startswith('drop')
                            else 'expected inventory is not enforced')
                assert expected in str(error), f'{label}: failed for wrong reason: {error}'
            else:
                raise AssertionError(f'{label}: mutation escaped')
    print('PASS: mutation verification rejected 2 inventory defects for the expected assertions')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--mutation-verify', action='store_true')
    args = parser.parse_args()
    check(ROOT)
    if args.mutation_verify:
        mutation_verify(ROOT)
    print(f'PASS: fixed kubeadm static-pod filename inventory ({len(APPROVED)} names)')


if __name__ == '__main__':
    main()
