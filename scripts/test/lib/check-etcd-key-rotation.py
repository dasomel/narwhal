#!/usr/bin/env python3
"""R518 (#1196): etcd encryption key rotation re-runs after completion, resumes on interruption, and reports key names.

Usage: check-etcd-key-rotation.py [--mutation-verify]
"""
from __future__ import annotations

import copy
import concurrent.futures
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from hang_timeout import HANG_TIMEOUT  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[3]
ROTATE = ROOT / "scripts/ops/rotate-etcd-encryption-key.sh"
REG = ROOT / "scripts/test/regression-check-kakao.sh"
DOC = ROOT / "docs/common/compliance-hardening.md"

SECRET_1 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
SECRET_2 = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
SECRET_MID = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="

SINGLE_CONFIG_TMPL = """apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: [secrets]
    providers:
      - aescbc:
          keys:
            - name: {name}
              secret: {secret}
      - identity: {{}}
"""

DUAL_CONFIG_TMPL = """apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: [secrets]
    providers:
      - aescbc:
          keys:
            - name: {first_name}
              secret: {first_secret}
            - name: {second_name}
              secret: {second_secret}
      - identity: {{}}
"""

INSTALL_STUB = """#!/usr/bin/env python3
import os, shutil, sys
args = sys.argv[1:]
is_dir = False
mode = None
rest = []
i = 0
while i < len(args):
    a = args[i]
    if a == "-d":
        is_dir = True
        i += 1
    elif a in ("-m", "-o", "-g"):
        if a == "-m":
            mode = int(args[i + 1], 8)
        i += 2
    else:
        rest.append(a)
        i += 1
if is_dir:
    for d in rest:
        os.makedirs(d, exist_ok=True)
        if mode is not None:
            os.chmod(d, mode)
else:
    src, dst = rest[0], rest[1]
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(src, dst)
    if mode is not None:
        os.chmod(dst, mode)
"""

KUBECTL_STUB = """#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
log_path = os.environ["STUB_LOG"]
if args == ["get", "secrets", "--all-namespaces", "-o", "json"]:
    print(json.dumps({"items": [{"metadata": {"namespace": "default", "name": "app-secret"}}]}))
elif len(args) >= 5 and args[0] == "-n" and args[2] == "get" and args[3] == "secret":
    print(json.dumps({"apiVersion": "v1", "kind": "Secret", "metadata": {"namespace": args[1], "name": args[4]}}))
elif args == ["replace", "-f", "-"]:
    if os.environ.get("FAIL_REPLACE") == "1":
        print("simulated replace error", file=sys.stderr)
        sys.exit(1)
    doc = json.load(sys.stdin)
    stamp = doc.get("metadata", {}).get("annotations", {}).get("narwhal.io/encryption-rotation", "")
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(f"kubectl-replace {doc['metadata']['namespace']}/{doc['metadata']['name']} {stamp}\\n")
else:
    print(f"unexpected kubectl args: {args}", file=sys.stderr)
    sys.exit(1)
"""

SSHPASS_STUB = """#!/usr/bin/env python3
import os, sys
with open(os.environ["STUB_LOG"], "a", encoding="utf-8") as f:
    f.write("sshpass " + " ".join(sys.argv[1:]) + "\\n")
"""

VERIFY_STUB = """#!/usr/bin/env python3
import os, sys
with open(os.environ["STUB_LOG"], "a", encoding="utf-8") as f:
    f.write("verify " + " ".join(sys.argv[1:]) + "\\n")
if os.environ.get("FAIL_VERIFY") == "1":
    sys.exit(1)
"""

DATE_STUB = """#!/bin/sh
if [ "${1:-}" = "-u" ]; then
  echo "2026-12-25T00:00:00Z"
else
  echo "1700000000"
fi
"""


def _write_exec(path: pathlib.Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def _setup_env(tmp: pathlib.Path, rotate_text: str) -> tuple[pathlib.Path, pathlib.Path, dict[str, str]]:
    fakebin = tmp / "bin"
    fakebin.mkdir(parents=True, exist_ok=True)
    _write_exec(fakebin / "sudo", '#!/bin/sh\nexec "$@"\n')
    _write_exec(fakebin / "chown", '#!/bin/sh\nexit 0\n')
    _write_exec(fakebin / "install", INSTALL_STUB)
    _write_exec(fakebin / "kubectl", KUBECTL_STUB)
    _write_exec(fakebin / "sshpass", SSHPASS_STUB)
    verify = tmp / "verify.sh"
    _write_exec(verify, VERIFY_STUB)

    script_real = tmp / "rotate-real.sh"
    script_real.write_text(rotate_text, encoding="utf-8")
    script_real.chmod(0o755)

    script_test = tmp / "rotate-test.sh"
    script_test.write_text(
        rotate_text.replace("if (( EUID != 0 && DRY_RUN == 0 )); then", "if (( 0 )); then"),
        encoding="utf-8",
    )
    script_test.chmod(0o755)

    env = os.environ.copy()
    env.update({
        "PATH": f"{fakebin}:{env['PATH']}",
        "CONFIG": str(tmp / "encryption-config.yaml"),
        "KEY_FILE": str(tmp / "encryption-key"),
        "STAGE_CONFIG": str(tmp / "staged-encryption-config.yaml"),
        "STATE": str(tmp / "rotation.state"),
        "VERIFY": str(verify),
        "STUB_LOG": str(tmp / "stub.log"),
        "NODE_SSH_USER": "vagrant",
    })
    return script_test, script_real, env


def _parse_keys(config_path: pathlib.Path) -> list[dict[str, str]]:
    doc = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    for res in doc["resources"]:
        if "secrets" in res["resources"]:
            for prov in res["providers"]:
                if "aescbc" in prov:
                    return list(prov["aescbc"]["keys"])
    raise AssertionError("missing aescbc keys in config")


def _extract_after_key(output: str) -> str:
    for line in output.splitlines():
        if "after key=" in line:
            return line.split("after key=", 1)[1].split()[0].rstrip(".,)")
    raise AssertionError(f"missing 'after key=' in output:\n{output}")


def _assert_no_secrets(res: subprocess.CompletedProcess[str], keys: list[dict[str, str]], extra_secrets: list[str] = ()) -> None:
    combined = res.stdout + res.stderr
    for s in [k["secret"] for k in keys] + list(extra_secrets):
        assert s not in combined, f"secret material leaked in output: {s}"


def _run(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, env=env, text=True, capture_output=True, timeout=HANG_TIMEOUT)


def _assert_all_steps(stdout: str) -> None:
    for n in range(1, 8):
        assert f"STEP {n}:" in stdout, f"missing STEP {n} in stdout:\n{stdout}"


def check(texts: dict[str, str]) -> list[str]:
    errors: list[str] = []

    def fail(msg: str) -> None:
        errors.append(msg)

    try:
        # 1. Two rotations in a row give two different key names and the second really passes all 7 phases.
        with tempfile.TemporaryDirectory(prefix="r518-two-") as td:
            tmp = pathlib.Path(td)
            script, _, env = _setup_env(tmp, texts["rotate"])
            cfg = pathlib.Path(env["CONFIG"])
            kfile = pathlib.Path(env["KEY_FILE"])
            staged = pathlib.Path(env["STAGE_CONFIG"])
            log = pathlib.Path(env["STUB_LOG"])
            cfg.write_text(SINGLE_CONFIG_TMPL.format(name="key1", secret=SECRET_1), encoding="utf-8")

            r1 = _run(["bash", str(script), "127.0.0.1", "127.0.0.2"], env)
            assert r1.returncode == 0, f"rotation 1 failed: {r1.stderr}"
            assert "Starting new rotation" in r1.stdout, f"rotation 1 did not report new rotation:\n{r1.stdout}"
            assert "before key=key1" in r1.stdout, f"rotation 1 missing before key=key1:\n{r1.stdout}"
            k2 = _extract_after_key(r1.stdout)
            assert k2 and k2 != "key1", f"rotation 1 produced invalid key name: {k2!r}"
            _assert_all_steps(r1.stdout)
            keys1 = _parse_keys(cfg)
            assert [k["name"] for k in keys1] == [k2], f"rotation 1 final keys wrong: {keys1}"
            sec2 = keys1[0]["secret"]
            assert sec2 != SECRET_1, "rotation 1 kept old secret bytes"
            assert kfile.read_text(encoding="utf-8").strip() == sec2, "KEY_FILE not updated after rotation 1"
            assert _parse_keys(staged) == keys1, "STAGE_CONFIG not updated after rotation 1"
            _assert_no_secrets(r1, keys1, [SECRET_1])
            state_after_r1 = pathlib.Path(env["STATE"]).exists()
            log_lines_1 = log.read_text(encoding="utf-8").splitlines()
            assert any("verify --strict 127.0.0.1 127.0.0.2" in ln for ln in log_lines_1), log_lines_1
            assert any("kubectl-replace default/app-secret" in ln for ln in log_lines_1), log_lines_1
            assert sum(1 for ln in log_lines_1 if ln.startswith("sshpass ")) >= 12, log_lines_1

            log.write_text("", encoding="utf-8")
            r2 = _run(["bash", str(script), "127.0.0.1", "127.0.0.2"], env)
            assert r2.returncode == 0, f"rotation 2 failed: {r2.stderr}"
            assert "Starting new rotation" in r2.stdout, f"rotation 2 did not start new rotation:\n{r2.stdout}"
            assert f"before key={k2}" in r2.stdout, f"rotation 2 missing before key={k2}:\n{r2.stdout}"
            k3 = _extract_after_key(r2.stdout)
            assert k3 and k3 != k2 and k3 != "key1", f"rotation 2 did not pick a new key name: {k2!r} -> {k3!r}"
            _assert_all_steps(r2.stdout)
            keys2 = _parse_keys(cfg)
            assert [k["name"] for k in keys2] == [k3], f"rotation 2 final keys wrong: {keys2}"
            sec3 = keys2[0]["secret"]
            assert sec3 != sec2 and sec3 != SECRET_1, "rotation 2 did not change secret bytes"
            assert kfile.read_text(encoding="utf-8").strip() == sec3, "KEY_FILE not updated after rotation 2"
            _assert_no_secrets(r2, keys2, [SECRET_1, sec2])
            assert not state_after_r1, "state file not cleared after rotation 1"
            assert not pathlib.Path(env["STATE"]).exists(), "state file not cleared after rotation 2"
            log_lines_2 = log.read_text(encoding="utf-8").splitlines()
            assert any("verify --strict 127.0.0.1 127.0.0.2" in ln for ln in log_lines_2), log_lines_2
            assert any("kubectl-replace default/app-secret" in ln for ln in log_lines_2), log_lines_2

        # 2. Same-second collision test with fixed date stub.
        with tempfile.TemporaryDirectory(prefix="r518-coll-") as td:
            tmp = pathlib.Path(td)
            script, _, env = _setup_env(tmp, texts["rotate"])
            cbin = tmp / "collbin"
            cbin.mkdir()
            _write_exec(cbin / "date", DATE_STUB)
            env["PATH"] = f"{cbin}:{env['PATH']}"
            cfg = pathlib.Path(env["CONFIG"])
            cfg.write_text(SINGLE_CONFIG_TMPL.format(name="key1", secret=SECRET_1), encoding="utf-8")

            c1 = _run(["bash", str(script), "127.0.0.1"], env)
            assert c1.returncode == 0, c1.stderr
            ck1 = _extract_after_key(c1.stdout)
            c2 = _run(["bash", str(script), "127.0.0.1"], env)
            assert c2.returncode == 0, c2.stderr
            ck2 = _extract_after_key(c2.stdout)
            _assert_all_steps(c2.stdout)
            assert ck1 != ck2, f"same-second rotations collided on key name: {ck1!r}"

        # 3. Existing cluster with legacy phase-7 state file (also covers crash between save_phase 7 and clearing state).
        with tempfile.TemporaryDirectory(prefix="r518-p7-") as td:
            tmp = pathlib.Path(td)
            script, _, env = _setup_env(tmp, texts["rotate"])
            cfg = pathlib.Path(env["CONFIG"])
            state = pathlib.Path(env["STATE"])
            cfg.write_text(SINGLE_CONFIG_TMPL.format(name="key-legacy", secret=SECRET_1), encoding="utf-8")
            state.write_text("7 key-legacy\n", encoding="utf-8")

            rp7 = _run(["bash", str(script), "127.0.0.1"], env)
            assert rp7.returncode == 0, rp7.stderr
            assert "Starting new rotation" in rp7.stdout, f"phase 7 state did not start new rotation:\n{rp7.stdout}"
            assert "before key=key-legacy" in rp7.stdout, rp7.stdout
            k_new = _extract_after_key(rp7.stdout)
            assert k_new != "key-legacy", "phase 7 state kept old key"
            _assert_all_steps(rp7.stdout)
            assert [k["name"] for k in _parse_keys(cfg)] == [k_new]

        # 4. Resume from every interrupted phase (0 before add, 0 after add, 1..6).
        # Phase 0 before mutate_config add: state has "0 key-aborted", config only has key1.
        with tempfile.TemporaryDirectory(prefix="r518-p0a-") as td:
            tmp = pathlib.Path(td)
            script, _, env = _setup_env(tmp, texts["rotate"])
            cfg = pathlib.Path(env["CONFIG"])
            state = pathlib.Path(env["STATE"])
            cfg.write_text(SINGLE_CONFIG_TMPL.format(name="key1", secret=SECRET_1), encoding="utf-8")
            state.write_text("0 key-aborted\n", encoding="utf-8")
            rp0a = _run(["bash", str(script), "127.0.0.1"], env)
            assert rp0a.returncode == 0, rp0a.stderr
            _assert_all_steps(rp0a.stdout)
            assert len(_parse_keys(cfg)) == 1 and _parse_keys(cfg)[0]["name"] != "key1"

        # Phase 0 after mutate_config add: state has "0 key-mid", config has [key1, key-mid].
        with tempfile.TemporaryDirectory(prefix="r518-p0b-") as td:
            tmp = pathlib.Path(td)
            script, _, env = _setup_env(tmp, texts["rotate"])
            cfg = pathlib.Path(env["CONFIG"])
            state = pathlib.Path(env["STATE"])
            cfg.write_text(DUAL_CONFIG_TMPL.format(first_name="key1", first_secret=SECRET_1, second_name="key-mid", second_secret=SECRET_MID), encoding="utf-8")
            state.write_text("0 key-mid\n", encoding="utf-8")
            rp0b = _run(["bash", str(script), "127.0.0.1"], env)
            assert rp0b.returncode == 0, rp0b.stderr
            assert "Resuming interrupted rotation at phase 0" in rp0b.stdout, f"phase 0 resume text missing:\n{rp0b.stdout}"
            assert "before key=key1" in rp0b.stdout and "after key=key-mid" in rp0b.stdout, rp0b.stdout
            _assert_all_steps(rp0b.stdout)
            assert _parse_keys(cfg) == [{"name": "key-mid", "secret": SECRET_MID}]

        # Phases 1..6
        for phase in range(1, 7):
            with tempfile.TemporaryDirectory(prefix=f"r518-p{phase}-") as td:
                tmp = pathlib.Path(td)
                script, _, env = _setup_env(tmp, texts["rotate"])
                cfg = pathlib.Path(env["CONFIG"])
                state = pathlib.Path(env["STATE"])
                if phase <= 2:
                    cfg.write_text(DUAL_CONFIG_TMPL.format(first_name="key1", first_secret=SECRET_1, second_name="key-mid", second_secret=SECRET_MID), encoding="utf-8")
                    pathlib.Path(env["KEY_FILE"]).write_text(SECRET_1 + "\n", encoding="utf-8")
                elif phase <= 5:
                    cfg.write_text(DUAL_CONFIG_TMPL.format(first_name="key-mid", first_secret=SECRET_MID, second_name="key1", second_secret=SECRET_1), encoding="utf-8")
                    pathlib.Path(env["KEY_FILE"]).write_text(SECRET_MID + "\n", encoding="utf-8")
                else:
                    cfg.write_text(SINGLE_CONFIG_TMPL.format(name="key-mid", secret=SECRET_MID), encoding="utf-8")
                    pathlib.Path(env["KEY_FILE"]).write_text(SECRET_MID + "\n", encoding="utf-8")
                state.write_text(f"{phase} key-mid\n", encoding="utf-8")

                rp = _run(["bash", str(script), "127.0.0.1"], env)
                assert rp.returncode == 0, f"resume phase {phase} failed: {rp.stderr}"
                assert f"Resuming interrupted rotation at phase {phase}" in rp.stdout, f"phase {phase} resume text missing:\n{rp.stdout}"
                assert "after key=key-mid" in rp.stdout, rp.stdout
                if phase < 6:
                    assert "before key=key1" in rp.stdout, rp.stdout
                else:
                    assert "before key=" in rp.stdout, rp.stdout
                for done_step in range(1, phase + 1):
                    assert f"STEP {done_step}:" not in rp.stdout, f"phase {phase} re-ran STEP {done_step}"
                for todo_step in range(phase + 1, 8):
                    assert f"STEP {todo_step}:" in rp.stdout, f"phase {phase} skipped STEP {todo_step}"
                assert _parse_keys(cfg) == [{"name": "key-mid", "secret": SECRET_MID}]
                assert pathlib.Path(env["KEY_FILE"]).read_text(encoding="utf-8").strip() == SECRET_MID
                _assert_no_secrets(rp, [{"name": "key-mid", "secret": SECRET_MID}], [SECRET_1])

        # 5. Crash safety gates: failed verify/replace keeps old key; missing key at phase 3 refuses.
        for fail_var in ("FAIL_VERIFY", "FAIL_REPLACE"):
            with tempfile.TemporaryDirectory(prefix="r518-gate-") as td:
                tmp = pathlib.Path(td)
                script, _, env = _setup_env(tmp, texts["rotate"])
                env[fail_var] = "1"
                cfg = pathlib.Path(env["CONFIG"])
                state = pathlib.Path(env["STATE"])
                cfg.write_text(DUAL_CONFIG_TMPL.format(first_name="key-mid", first_secret=SECRET_MID, second_name="key1", second_secret=SECRET_1), encoding="utf-8")
                state.write_text("4 key-mid\n", encoding="utf-8")
                rg = _run(["bash", str(script), "127.0.0.1"], env)
                assert rg.returncode != 0, f"{fail_var} should fail"
                assert "STEP 6:" not in rg.stdout, rg.stdout
                assert len(_parse_keys(cfg)) == 2, "old key removed despite failed phase 5"
                assert state.read_text(encoding="utf-8") == "4 key-mid\n", "state advanced despite failure"

        with tempfile.TemporaryDirectory(prefix="r518-miss-") as td:
            tmp = pathlib.Path(td)
            script, _, env = _setup_env(tmp, texts["rotate"])
            cfg = pathlib.Path(env["CONFIG"])
            state = pathlib.Path(env["STATE"])
            orig = SINGLE_CONFIG_TMPL.format(name="key1", secret=SECRET_1)
            cfg.write_text(orig, encoding="utf-8")
            state.write_text("3 key-missing\n", encoding="utf-8")
            rm = _run(["bash", str(script), "127.0.0.1"], env)
            assert rm.returncode != 0, "missing key in config should fail"
            assert cfg.read_text(encoding="utf-8") == orig

        # 6. Invalid state files still stop and write nothing.
        for bad_state in ("", "   \n", "8 key1\n", "abc key1\n", "3\n", "7\n", "3 key1 extra\n"):
            with tempfile.TemporaryDirectory(prefix="r518-bad-") as td:
                tmp = pathlib.Path(td)
                script, _, env = _setup_env(tmp, texts["rotate"])
                cfg = pathlib.Path(env["CONFIG"])
                state = pathlib.Path(env["STATE"])
                orig = SINGLE_CONFIG_TMPL.format(name="key1", secret=SECRET_1)
                cfg.write_text(orig, encoding="utf-8")
                state.write_text(bad_state, encoding="utf-8")
                rb = _run(["bash", str(script), "127.0.0.1"], env)
                assert rb.returncode != 0, f"invalid state {bad_state!r} did not fail"
                assert cfg.read_text(encoding="utf-8") == orig
                assert state.read_text(encoding="utf-8") == bad_state

        # 7. --dry-run (unmodified script without EUID bypass) reports start/resume + before/after and writes nothing.
        for label, init_state, init_cfg, expect_text, expect_before, expect_after, expect_step_start in (
            ("fresh", None, SINGLE_CONFIG_TMPL.format(name="key1", secret=SECRET_1), "Starting new rotation", "key1", None, 1),
            ("finished-p7", "7 key1\n", SINGLE_CONFIG_TMPL.format(name="key1", secret=SECRET_1), "Starting new rotation", "key1", None, 1),
            ("resumed-p3", "3 key-mid\n", DUAL_CONFIG_TMPL.format(first_name="key-mid", first_secret=SECRET_MID, second_name="key1", second_secret=SECRET_1), "Resuming interrupted rotation at phase 3", "key1", "key-mid", 4),
        ):
            with tempfile.TemporaryDirectory(prefix=f"r518-dry-{label}-") as td:
                tmp = pathlib.Path(td)
                _, real_script, env = _setup_env(tmp, texts["rotate"])
                cfg = pathlib.Path(env["CONFIG"])
                state = pathlib.Path(env["STATE"])
                kfile = pathlib.Path(env["KEY_FILE"])
                staged = pathlib.Path(env["STAGE_CONFIG"])
                cfg.write_text(init_cfg, encoding="utf-8")
                if init_state is not None:
                    state.write_text(init_state, encoding="utf-8")
                rd = _run(["bash", str(real_script), "--dry-run", "127.0.0.1"], env)
                assert rd.returncode == 0, f"dry-run {label} failed: {rd.stderr}"
                assert expect_text in rd.stdout, f"dry-run {label} missing {expect_text!r}:\n{rd.stdout}"
                assert f"before key={expect_before}" in rd.stdout, rd.stdout
                after_k = _extract_after_key(rd.stdout)
                if expect_after is not None:
                    assert after_k == expect_after, f"dry-run {label} wrong after key: {after_k}"
                else:
                    assert after_k and after_k != expect_before
                for s in range(expect_step_start, 8):
                    assert f"STEP {s}:" in rd.stdout, f"dry-run {label} missing STEP {s}"
                assert cfg.read_text(encoding="utf-8") == init_cfg, f"dry-run {label} modified config"
                if init_state is None:
                    assert not state.exists(), f"dry-run {label} created state"
                else:
                    assert state.read_text(encoding="utf-8") == init_state, f"dry-run {label} modified state"
                assert not kfile.exists(), f"dry-run {label} created KEY_FILE"
                assert not staged.exists(), f"dry-run {label} created STAGE_CONFIG"
                _assert_no_secrets(rd, _parse_keys(cfg))

        # 8. Runner registration and runbook checks.
        reg_active = "\n".join(line for line in texts["reg"].splitlines() if not line.lstrip().startswith("#"))
        if not re.search(r"^\s*check R518\s", reg_active, re.M) or "check-etcd-key-rotation.py --mutation-verify" not in reg_active:
            fail(f"{REG} must register R518 with check-etcd-key-rotation.py --mutation-verify")
        doc = texts["doc"]
        for needle, desc in (
            ("encryption-config.yaml", "key name / config check in runbook"),
            ("sha256sum", "config/key SHA-256 comparison in runbook"),
            ("etcd-encryption-check.sh", "verifier reference in runbook"),
            ("#1178", "separate key backup reminder (#1178) in runbook"),
        ):
            if needle not in doc:
                fail(f"{DOC} missing {desc} ({needle!r})")
    except AssertionError as exc:
        fail(str(exc))

    return errors


MUTATIONS = [
    (
        "restore old behaviour (keep phase 7 and never clear state)",
        "rotate",
        "  if (( PHASE == 7 )); then\n",
        "  if (( 0 )); then\n",
        "rotation 2 did not start new rotation",
    ),
    (
        "only clear state at end without handling existing phase 7 state",
        "rotate",
        "  if (( PHASE == 7 )); then\n",
        "  if (( 0 )); then\n",
        "phase 7 state did not start new rotation",
    ),
    (
        "key name collision (fixed name on same-second run)",
        "rotate",
        '    suffix="$(python3 -c \'import secrets; print(secrets.token_hex(4))\')"',
        '    printf "key-%s\\n" "$(date +%s)"; return 0; suffix="unused"',
        "collided",
    ),
    (
        "state file left behind after clean rotation",
        "rotate",
        "  sudo rm -f \"$STATE\"\n",
        "  true\n",
        "state file not cleared",
    ),
    (
        "no before/after key names in output",
        "rotate",
        'echo "Starting new rotation: before key=$BEFORE_KEY_NAME, after key=$NEW_KEY_NAME"',
        'echo "Starting new rotation"',
        "missing before key=",
    ),
    (
        "no resume message in output",
        "rotate",
        'echo "Resuming interrupted rotation at phase $PHASE: before key=$BEFORE_KEY_NAME, after key=$NEW_KEY_NAME"',
        'echo "Continuing"',
        "resume text missing",
    ),
    (
        "dry-run writes state file",
        "rotate",
        "  (( DRY_RUN )) && return 0",
        "  :",
        "dry-run",
    ),
    (
        "empty state file ignored instead of failing",
        "rotate",
        '[[ "$PHASE" =~ ^[0-7]$ && -z "$extra" ]] || { echo "invalid rotation state file: $STATE" >&2; exit 1; }',
        '[[ "$PHASE" =~ ^[0-7]$ && -z "$extra" ]] || PHASE=0',
        "did not fail",
    ),
    (
        "R518 registration removed",
        "reg",
        "check R518 ",
        "# check R518 ",
        "must register R518",
    ),
    (
        "runbook missing #1178 separate key copy reminder",
        "doc",
        "#1178",
        "#0000",
        "separate key backup reminder",
    ),
]


def main() -> int:
    texts = {
        "rotate": ROTATE.read_text(encoding="utf-8"),
        "reg": REG.read_text(encoding="utf-8"),
        "doc": DOC.read_text(encoding="utf-8"),
    }
    errors = check(texts)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1

    if "--mutation-verify" in sys.argv:
        def _check_mut(item: tuple[str, str, str, str, str]) -> str | None:
            name, key, old, new, reason = item
            mutated = copy.copy(texts)
            if old not in mutated[key]:
                return f"FAIL: mutation anchor not found for {name}"
            if name.startswith("restore old behaviour"):
                mutated[key] = mutated[key].replace(old, new, 1).replace("  clear_state\n", "  true\n", 1)
            else:
                mutated[key] = mutated[key].replace(old, new, 1)
            errs = check(mutated)
            if not any(reason in e for e in errs):
                return f"FAIL: mutation {name!r} not rejected with {reason!r}: {errs}"
            return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            for msg in pool.map(_check_mut, MUTATIONS):
                if msg:
                    print(msg, file=sys.stderr)
                    return 1
        print(f"PASS: R518 etcd encryption key rotation behavioral checks ({len(MUTATIONS)} mutations rejected)")
    else:
        print("PASS: R518 etcd encryption key rotation behavioral checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
