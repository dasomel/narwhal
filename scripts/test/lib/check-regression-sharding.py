#!/usr/bin/env python3
"""R515: static regression sharding loses no check and fails closed on broken shard sets."""

from __future__ import annotations

import copy
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]
RUNNER = ROOT / "scripts/test/regression-check-kakao.sh"
SHARD_LIB = ROOT / "scripts/test/lib/regression-shard.sh"
HEAVY_TSV = ROOT / "scripts/test/lib/regression-heavy-checks.tsv"
MERGER = ROOT / "scripts/ci/merge-regression-reports.py"
RECORDER = ROOT / "scripts/research/run-recorded.py"
LINT_WF = ROOT / ".github/workflows/lint.yml"

FIXTURE_RUN_STATIC = """run_static() {
  section "STATIC — fixture"
  ok INLINE_PASS "fixture inline pass"
  check R426 "fixture heavy 1" true
  check F01 "fixture light 1" true
  check_not F02 "fixture light 2" false
  warn INLINE_WARN "fixture inline warn"
  check R513 "fixture heavy 2" true
  check F03 "fixture light 3" test "${FIXTURE_FAIL:-0}" != "1"
  check_not R471b "fixture heavy 3" false
  check F04 "fixture light 4" true
  check F05 "fixture light 5" true
}"""


def _stage_fixture(tmp: pathlib.Path, r_txt: str, s_txt: str, h_txt: str, m_txt: str) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    (tmp / "scripts/test/lib").mkdir(parents=True, exist_ok=True)
    (tmp / "scripts/ci").mkdir(parents=True, exist_ok=True)
    start = r_txt.index("run_static() {\n")
    end = r_txt.index("\n}\n\n#=========================================\n# Runtime:", start) + 3
    runner_p = tmp / "scripts/test/regression-check-kakao.sh"
    heavy_p = tmp / "scripts/test/lib/regression-heavy-checks.tsv"
    merger_p = tmp / "scripts/ci/merge-regression-reports.py"
    runner_p.write_text(r_txt[:start] + FIXTURE_RUN_STATIC + "\n" + r_txt[end:], encoding="utf-8")
    runner_p.chmod(0o755)
    (tmp / "scripts/test/lib/regression-shard.sh").write_text(s_txt, encoding="utf-8")
    heavy_p.write_text(h_txt, encoding="utf-8")
    merger_p.write_text(m_txt, encoding="utf-8")
    return runner_p, heavy_p, merger_p


def _run_merge(merger: pathlib.Path, reports: list[pathlib.Path], out: pathlib.Path, expected: int | None = None) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, str(merger), "--output", str(out)]
    if expected is not None:
        cmd.extend(["--expected-shards", str(expected)])
    return subprocess.run([*cmd, *(str(p) for p in reports)], capture_output=True, text=True)


def _assert_fail_closed(cp: subprocess.CompletedProcess[str], out: pathlib.Path, expect: str) -> None:
    assert cp.returncode == 2 and not out.exists(), f"expected rc=2 with no output ({expect}), got rc={cp.returncode}"
    assert "Traceback" not in cp.stderr and expect in cp.stderr, f"expected '{expect}' without traceback, got: {cp.stderr}"


def check_workflow(lint_text: str) -> None:
    wf = yaml.safe_load(lint_text)
    assert isinstance(wf, dict) and wf.get("permissions") == {"contents": "read"}, "workflow permissions must stay contents: read"
    jobs = wf.get("jobs") or {}
    shard_job, agg_job = jobs.get("regression-static-shard"), jobs.get("regression-static")
    assert isinstance(shard_job, dict) and isinstance(agg_job, dict), "lint.yml missing shard or aggregate job"
    strategy = shard_job.get("strategy") or {}
    assert strategy.get("fail-fast") is False, "regression-static-shard must set fail-fast: false"
    assert (strategy.get("matrix") or {}).get("shard") == [1, 2, 3, 4, 5, 6, 7, 8], "matrix must run shards 1..8"
    assert agg_job.get("name") == "Clean-install regression (static)", "aggregate job must keep exact required name"
    needs = agg_job.get("needs")
    assert "regression-static-shard" in ([needs] if isinstance(needs, str) else list(needs or []))
    assert "always()" in str(agg_job.get("if", "")), "aggregate job must run under always()"
    steps = agg_job.get("steps") or []
    for step in [*shard_job.get("steps", []), *steps]:
        assert "continue-on-error" not in step, f"continue-on-error would hide a failure: {step.get('name')}"
    for job in (shard_job, agg_job):
        assert "continue-on-error" not in job, "a shard or aggregate job must not continue-on-error"
    gate = [s for s in steps if "needs.regression-static-shard.result" in str((s.get("env") or {}).get("SHARDS_RESULT", ""))]
    assert len(gate) == 1 and "always()" in str(gate[0].get("if", "")), "aggregate job needs one always() shard-result step"
    for result, ok in (("success", True), ("failure", False), ("cancelled", False), ("skipped", False), ("", False)):
        rc = subprocess.run(["bash", "-e", "-c", gate[0]["run"]], env={**os.environ, "SHARDS_RESULT": result}, capture_output=True).returncode
        assert (rc == 0) is ok, f"shard-result step exits {rc} for matrix result {result!r}"
    merge = [s for s in steps if "merge-regression-reports.py" in str(s.get("run", ""))]
    download = [s for s in steps if str(s.get("uses", "")).startswith("actions/download-artifact@")]
    assert len(merge) == 1 and len(download) == 1, "aggregate job needs exactly one download step and one merge step"
    for step in (*merge, *download):
        assert "if" not in step, f"an 'if' can skip a step that must always count: {step.get('name')}"
    assert "unittest discover -s scripts/research/tests" in str(merge[0]["run"])
    evidence = [s.get("with") or {} for s in steps if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
    assert [w.get("name") for w in evidence] == ["research-evidence-regression-static"]
    assert evidence[0].get("path") == "${{ runner.temp }}/research-evidence/"
    uploads = [s.get("with") or {} for s in shard_job.get("steps", []) if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
    assert [w.get("retention-days") for w in uploads] == [7], "shard reports must outlive a later re-run of failed jobs"
    shard_runs = [str(s["run"]) for s in shard_job.get("steps", []) if "regression-check-kakao.sh" in str(s.get("run", ""))]
    assert len(shard_runs) == 1, "shard job needs exactly one runner step"
    return shard_runs[0], merge[0]


def check_shard_step(step_run: str, runner_text: str, shard_lib_text: str, heavy_text: str, merger_text: str) -> None:
    """The workflow's own shard step, run on the fixture, exits non-zero exactly when its shard has a FAIL."""
    with tempfile.TemporaryDirectory(prefix="narwhal-r515-step-") as tmp_s:
        tmp = pathlib.Path(tmp_s)
        _stage_fixture(tmp, runner_text, shard_lib_text, heavy_text, merger_text)
        failed = []
        for k in range(1, 9):
            env = {**os.environ, "RUNNER_TEMP": str(tmp), "MATRIX_SHARD": str(k), "FIXTURE_FAIL": "1"}
            rc = subprocess.run(["bash", "-e", "-c", step_run], cwd=tmp, env=env, capture_output=True, text=True).returncode
            doc = json.loads((tmp / f"regression-shards/shard-{k}.json").read_text(encoding="utf-8"))
            assert (rc != 0) is (doc["summary"]["fail"] > 0), f"shard step {k} exit {rc} disagrees with its report"
            failed.append(rc != 0)
        assert failed.count(True) == 1, f"exactly one shard owns the failing fixture check, got {failed}"


def make_shard_sets(tmp: pathlib.Path, runner_text: str, shard_lib_text: str, heavy_text: str, merger_text: str) -> dict[str, list[pathlib.Path]]:
    """Real shard reports of the fixture: what the download step leaves for the merge step."""
    runner, _, _ = _stage_fixture(tmp, runner_text, shard_lib_text, heavy_text, merger_text)
    sets = {}
    for name, n, fail in (("complete", 8, "0"), ("failing", 8, "1"), ("four", 4, "0")):
        sets[name] = [tmp / name / f"shard-{k}.json" for k in range(1, n + 1)]
        (tmp / name).mkdir()
        for k, report in enumerate(sets[name], start=1):
            subprocess.run(["bash", str(runner), "--static", "--shard", f"{k}/{n}", "--json-report", str(report)],
                           cwd=tmp, env={**os.environ, "FIXTURE_FAIL": fail}, capture_output=True, text=True)
            assert report.is_file(), f"no report from fixture shard {k}/{n}"
    sets["one-missing"] = sets["complete"][:-1]
    return sets


def check_merge_step(step: dict, sets: dict[str, list[pathlib.Path]], runner_text: str, shard_lib_text: str, heavy_text: str, merger_text: str) -> None:
    """The workflow's own merge step, run on fixture reports, passes only for a complete set without a FAIL."""
    with tempfile.TemporaryDirectory(prefix="narwhal-r515-merge-") as tmp_s:
        tmp = pathlib.Path(tmp_s)
        _stage_fixture(tmp, runner_text, shard_lib_text, heavy_text, merger_text)
        for rel in (*(f"scripts/research/{p.name}" for p in RECORDER.parent.glob("*.py")), "research/schemas/evidence-1.0.schema.json"):
            (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / rel, tmp / rel)
        # The recorder needs an origin remote and a revision.
        for args in (["init", "-q"], ["remote", "add", "origin", "https://github.com/dasomel/narwhal.git"],
                     ["-c", "user.name=r515", "-c", "user.email=r515@example.invalid", "-c", "commit.gpgsign=false",
                      "-c", "core.hooksPath=/dev/null", "commit", "-q", "--allow-empty", "-m", "fixture"]):
            subprocess.run(["git", "-C", str(tmp), *args], check=True, capture_output=True)
        # The step also runs the recorder's unit tests; one stub test stands in, the real ones run in CI and make test.
        (tmp / "scripts/research/tests").mkdir()
        (tmp / "scripts/research/tests/test_stub.py").write_text(
            "import unittest\n\n\nclass Stub(unittest.TestCase):\n    def test_stub(self):\n        pass\n", encoding="utf-8")
        for name, ok in (("complete", True), ("one-missing", False), ("failing", False), ("four", False)):
            runner_temp = tmp / f"rt-{name}"
            (runner_temp / "regression-shards").mkdir(parents=True)
            for report in sets[name]:
                shutil.copy(report, runner_temp / "regression-shards" / report.name)
            env = {**os.environ, "RUNNER_TEMP": str(runner_temp)}
            env.update({k: str(v).replace("${{ runner.temp }}", str(runner_temp)) for k, v in (step.get("env") or {}).items()})
            cp = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp, env=env, capture_output=True, text=True)
            assert (cp.returncode == 0) is ok, f"merge step exits {cp.returncode} for the {name} set: {cp.stderr[-300:]}"
            if ok:
                assert (runner_temp / "research-evidence/narwhal-regression-report.json").is_file(), "merged report is not in the evidence artifact"


def check_fixture_behavior(runner_text: str, shard_lib_text: str, heavy_text: str, merger_text: str) -> None:
    bash_bin = "/bin/bash" if pathlib.Path("/bin/bash").is_file() else "bash"
    with tempfile.TemporaryDirectory(prefix="narwhal-r515-") as tmp_s:
        tmp = pathlib.Path(tmp_s)
        runner, heavy_p, merger = _stage_fixture(tmp, runner_text, shard_lib_text, heavy_text, merger_text)

        for bad_args in (
            ["--static", "--shard"], ["--static", "--shard", "0/3"], ["--static", "--shard", "4/3"],
            ["--static", "--shard", "1/0"], ["--static", "--shard", "01/3"], ["--static", "--shard", "a/b"],
            ["--static", "--shard", "1/2/3"], ["--shard", "1/3"], ["--runtime", "--shard", "1/3"], ["--all", "--shard", "1/3"],
        ):
            assert subprocess.run([bash_bin, str(runner), *bad_args], cwd=tmp, capture_output=True, text=True).returncode == 2, f"bad args accepted: {bad_args}"

        for empty in (["--static", "--shard", ""], ["--static", "--shard", "1/3", "--shard", "1/3"]):
            assert subprocess.run([bash_bin, str(runner), *empty], cwd=tmp, capture_output=True, text=True).returncode == 2, f"bad args accepted: {empty}"

        unsharded_json = tmp / "unsharded.json"
        assert subprocess.run([bash_bin, str(runner), "--static", "--json-report", str(unsharded_json)], cwd=tmp, capture_output=True, text=True).returncode == 0
        unsharded = json.loads(unsharded_json.read_text(encoding="utf-8"))
        assert "shard" not in unsharded and "sharded_calls" not in unsharded
        assert unsharded["summary"] == {"pass": 9, "fail": 0, "warn": 1, "total": 10}

        shard_files, shard_docs = [], []
        for k in (1, 2, 3):
            sp = tmp / f"s{k}.json"
            assert subprocess.run([bash_bin, str(runner), "--static", "--shard", f"{k}/3", "--json-report", str(sp)], cwd=tmp, capture_output=True, text=True).returncode == 0
            doc = json.loads(sp.read_text(encoding="utf-8"))
            assert doc.get("shard") == {"index": k, "count": 3} and len(doc.get("sharded_calls", [])) == 8
            shard_files.append(sp)
            shard_docs.append(doc)

        merged_json = tmp / "merged.json"
        cp_rec = subprocess.run(
            [sys.executable, str(RECORDER), "--task", "regression-static", "--event-type", "test",
             "--test-report", str(merged_json), "--", sys.executable, str(merger),
             "--expected-shards", "3", "--output", str(merged_json), *(str(p) for p in shard_files)],
            cwd=ROOT, env={**os.environ, "RESEARCH_EVIDENCE_DIR": str(tmp / "ev")}, capture_output=True, text=True,
        )
        assert cp_rec.returncode == 0, f"good merge via run-recorded failed: {cp_rec.stderr}"
        assert "warnings: INLINE_WARN\n" in cp_rec.stdout, "merge log must name the warnings"
        merged = json.loads(merged_json.read_text(encoding="utf-8"))
        assert merged["summary"] == unsharded["summary"]
        assert [(c["id"], c["status"], c["description"]) for c in merged["checks"]] == [(c["id"], c["status"], c["description"]) for c in unsharded["checks"]]

        def write_case(name: str, docs: list[dict]) -> list[pathlib.Path]:
            cdir = tmp / name
            cdir.mkdir(parents=True, exist_ok=True)
            paths = [cdir / f"r{i}.json" for i in range(len(docs))]
            for p, d in zip(paths, docs):
                p.write_text(json.dumps(d), encoding="utf-8")
            return paths

        worst_docs = copy.deepcopy(shard_docs)
        for lst in (worst_docs[1]["inline_checks"], worst_docs[1]["checks"]):
            for item in lst:
                if item["id"] == "INLINE_PASS":
                    item["status"] = "FAIL"
        worst_docs[1]["summary"]["pass"] -= 1
        worst_docs[1]["summary"]["fail"] += 1
        out_w = tmp / "out-worst.json"
        cp_w = _run_merge(merger, write_case("worst", worst_docs), out_w, expected=3)
        assert cp_w.returncode != 0 and "INLINE_PASS" in cp_w.stdout and json.loads(out_w.read_text(encoding="utf-8"))["summary"]["fail"] == 1

        bad_out = tmp / "must-not-exist.json"
        _assert_fail_closed(_run_merge(merger, shard_files[:2], bad_out), bad_out, "missing shard")
        _assert_fail_closed(_run_merge(merger, [], bad_out, expected=3), bad_out, "no shard report")
        _assert_fail_closed(_run_merge(merger, [shard_files[0], shard_files[0], shard_files[1]], bad_out), bad_out, "duplicate shard")
        _assert_fail_closed(_run_merge(merger, [shard_files[0], shard_files[0], shard_files[1], shard_files[2]], bad_out), bad_out, "duplicate shard")

        pos_f01 = next(i for i, c in enumerate(shard_docs[0]["sharded_calls"]) if c["id"] == "F01")
        owner_idx = next(i for i in range(3) if shard_docs[i]["sharded_calls"][pos_f01]["ran"])
        other_idx = (owner_idx + 1) % 3

        twice = copy.deepcopy(shard_docs)
        entry_copy = {k: twice[owner_idx]["sharded_calls"][pos_f01][k] for k in ("id", "status", "timestamp", "description")}
        twice[other_idx]["sharded_calls"][pos_f01] = {"seq": pos_f01 + 1, **entry_copy, "ran": True}
        twice[other_idx]["checks"].append(entry_copy)
        twice[other_idx]["summary"]["pass"] += 1
        twice[other_idx]["summary"]["total"] += 1
        _assert_fail_closed(_run_merge(merger, write_case("twice", twice), bad_out), bad_out, "multiple shards")

        nowhere = copy.deepcopy(shard_docs)
        nowhere[owner_idx]["sharded_calls"][pos_f01] = {"seq": pos_f01 + 1, "id": "F01", "ran": False}
        nowhere[owner_idx]["checks"] = [c for c in nowhere[owner_idx]["checks"] if c["id"] != "F01"]
        nowhere[owner_idx]["summary"]["pass"] -= 1
        nowhere[owner_idx]["summary"]["total"] -= 1
        _assert_fail_closed(_run_merge(merger, write_case("nowhere", nowhere), bad_out), bad_out, "0 shards")

        diff_id = copy.deepcopy(shard_docs)
        diff_id[other_idx]["sharded_calls"][pos_f01]["id"] = "F01_DRIFT"
        _assert_fail_closed(_run_merge(merger, write_case("diff-id", diff_id), bad_out), bad_out, "sequence->id")

        diff_sha = copy.deepcopy(shard_docs)
        diff_sha[2]["git_commit"] = "0" * 40
        _assert_fail_closed(_run_merge(merger, write_case("diff-sha", diff_sha), bad_out), bad_out, "git_commit")

        diff_mode = copy.deepcopy(shard_docs)
        diff_mode[2]["mode"] = "--all"
        _assert_fail_closed(_run_merge(merger, write_case("diff-mode", diff_mode), bad_out), bad_out, "mode")

        bad_summary = copy.deepcopy(shard_docs)
        bad_summary[0]["summary"]["pass"] += 1
        _assert_fail_closed(_run_merge(merger, write_case("bad-summary", bad_summary), bad_out), bad_out, "disagrees with checks")

        gap = copy.deepcopy(shard_docs)
        for doc in gap:
            doc["sharded_calls"][pos_f01]["seq"] = 99
        _assert_fail_closed(_run_merge(merger, write_case("gap", gap), bad_out), bad_out, "expected seq=")

        # A FAIL that is only in `checks` has no call and no inline block behind it; merging would drop it.
        orphan = copy.deepcopy(shard_docs)
        orphan[0]["checks"].append({"id": "F99", "status": "FAIL", "timestamp": "2026-12-25T00:00:00Z", "description": "orphan"})
        orphan[0]["summary"]["fail"] += 1
        orphan[0]["summary"]["total"] += 1
        _assert_fail_closed(_run_merge(merger, write_case("orphan", orphan), bad_out), bad_out, "does not equal ran")

        _assert_fail_closed(_run_merge(merger, shard_files, bad_out, expected=8), bad_out, "expected 8 shards")

        fail_shards, saw_nonzero = [], False
        for k in (1, 2, 3):
            fp = tmp / f"fail-s{k}.json"
            rc = subprocess.run([bash_bin, str(runner), "--static", "--shard", f"{k}/3", "--json-report", str(fp)],
                                cwd=tmp, env={**os.environ, "FIXTURE_FAIL": "1"}, capture_output=True, text=True).returncode
            saw_nonzero = saw_nonzero or (rc != 0)
            assert fp.is_file()
            fail_shards.append(fp)
        assert saw_nonzero
        fail_merged = tmp / "fail-merged.json"
        cp_fm = _run_merge(merger, fail_shards, fail_merged, expected=3)
        assert cp_fm.returncode != 0 and "F03" in cp_fm.stdout
        assert json.loads(fail_merged.read_text(encoding="utf-8"))["summary"] == {"pass": 8, "fail": 1, "warn": 1, "total": 10}

        heavy_p.write_text("R_STALE_GONE\t999\nR426\t531\n", encoding="utf-8")
        stale_shards = [tmp / f"stale-s{k}.json" for k in (1, 2, 3)]
        for k, sp in zip((1, 2, 3), stale_shards):
            assert subprocess.run([bash_bin, str(runner), "--static", "--shard", f"{k}/3", "--json-report", str(sp)], cwd=tmp, capture_output=True, text=True).returncode == 0
        assert _run_merge(merger, stale_shards, tmp / "stale-out.json", expected=3).returncode == 0


def extract_static_sequence(runner_text: str) -> list[tuple[int, str]]:
    block = runner_text[runner_text.index("run_static() {\n"):runner_text.index("#=========================================\n# Runtime:")]
    return list(enumerate(re.findall(r"^[ \t]*(?:check|check_not) \"?([^ \"]+)", block, re.M), start=1))


def check_real_n8_ownership(seq_calls: list[tuple[int, str]], shard_lib_text: str, heavy_text: str) -> int:
    assert len(seq_calls) >= 600, f"expected >= 600 static check statements, got {len(seq_calls)}"
    with tempfile.TemporaryDirectory(prefix="narwhal-r515-n8-") as tmp_s:
        tmp = pathlib.Path(tmp_s)
        shard_p, heavy_p, calls_p, probe = tmp / "shard.sh", tmp / "heavy.tsv", tmp / "calls.tsv", tmp / "probe.sh"
        shard_p.write_text(shard_lib_text, encoding="utf-8")
        heavy_p.write_text(heavy_text, encoding="utf-8")
        calls_p.write_text("".join(f"{s}\t{c}\n" for s, c in seq_calls), encoding="utf-8")
        probe.write_text(
            f'#!/usr/bin/env bash\nset -euo pipefail\nsource "{shard_p}"\nshard_init 8 "{heavy_p}"\n'
            'while IFS=$\'\\t\' read -r seq id; do o=""; k=1; while [ "${k}" -le 8 ]; do SHARD_INDEX="${k}"; '
            'if shard_owns "${seq}" "${id}"; then o="${o}${k},"; fi; k=$((k + 1)); done; '
            f'printf "%s\\t%s\\t%s\\n" "${{seq}}" "${{id}}" "${{o%,}}"; done < "{calls_p}"\n',
            encoding="utf-8",
        )
        shells = list(dict.fromkeys(s for s in ["/bin/bash", shutil.which("bash") or ""] if s and pathlib.Path(s).is_file()))
        outputs = [subprocess.run([sh, str(probe)], cwd=ROOT, capture_output=True, text=True, check=True).stdout for sh in shells]
        if len(outputs) > 1:
            assert outputs[0] == outputs[1], "ownership differs between /bin/bash and PATH bash"
        rows = [ln.split("\t") for ln in outputs[0].splitlines() if ln.strip()]
        assert len(rows) == len(seq_calls)
        for expected_seq, (seq_s, cid, owners) in enumerate(rows, start=1):
            owner_list = [int(x) for x in owners.split(",") if x]
            assert int(seq_s) == expected_seq and len(owner_list) == 1 and 1 <= owner_list[0] <= 8, f"seq {expected_seq} ({cid}) owners={owners!r}"
        return len(rows)


def main() -> int:
    r_txt, s_txt = RUNNER.read_text(encoding="utf-8"), SHARD_LIB.read_text(encoding="utf-8")
    h_txt, m_txt, l_txt = HEAVY_TSV.read_text(encoding="utf-8"), MERGER.read_text(encoding="utf-8"), LINT_WF.read_text(encoding="utf-8")
    sets_dir = tempfile.TemporaryDirectory(prefix="narwhal-r515-sets-")

    def check_lint(lint_text: str) -> None:
        shard_run, merge_step = check_workflow(lint_text)
        check_shard_step(shard_run, r_txt, s_txt, h_txt, m_txt)
        check_merge_step(merge_step, sets, r_txt, s_txt, h_txt, m_txt)

    try:
        sets = make_shard_sets(pathlib.Path(sets_dir.name), r_txt, s_txt, h_txt, m_txt)
        check_lint(l_txt)
        check_fixture_behavior(r_txt, s_txt, h_txt, m_txt)
        seq_calls = extract_static_sequence(r_txt)
        total_calls = check_real_n8_ownership(seq_calls, s_txt, h_txt)
    except (AssertionError, subprocess.CalledProcessError) as exc:
        print(f"FAIL: R515 {exc}", file=sys.stderr)
        return 1

    if "--mutation-verify" in sys.argv[1:]:
        mutations = [
            ("missing shard ignored", "m", "if missing:\n        raise MergeError", "if False:\n        raise MergeError"),
            ("duplicate shard ignored", "m", "if duplicates:\n        raise MergeError", "if False:\n        raise MergeError"),
            ("call run nowhere ignored", "m", "if not runners:\n            raise MergeError", "if False:\n            raise MergeError"),
            ("call run twice ignored", "m", "if len(runners) > 1:\n            idxs", "if False:\n            idxs"),
            ("sequence->id drift ignored", "m", "if cur_map != ref_map:\n            raise MergeError", "if False:\n            raise MergeError"),
            ("git_commit drift ignored", "m", "if len(commits) != 1:\n        raise MergeError", "if False:\n        raise MergeError"),
            ("failed check exits 0", "m", "return min(len(failed_ids), 125)", "return 0"),
            ("inline dedup keeps best status", "m", 'if STATUS_RANK[entry["status"]] > STATUS_RANK[prev_entry["status"]]:', 'if STATUS_RANK[entry["status"]] < STATUS_RANK[prev_entry["status"]]:'),
            ("round-robin off-by-one", "s", "SHARD_OWNER_OUT=$(( ((seq - 1) % SHARD_COUNT) + 1 ))", "SHARD_OWNER_OUT=$(( seq % SHARD_COUNT ))"),
            ("K > N accepted", "s", '|| [ "${k_str}" -gt "${n_str}" ]', ""),
            ("check_not runs in every shard", "r", 'shard_gate "${id}" || return 0\n  local output\n  output=$(mktemp) || return 1\n  [ -z', 'local output\n  output=$(mktemp) || return 1\n  [ -z'),
            ("skipped call not logged", "r", '[ -z "${SHARD_LOG}" ] || printf', '[ -z "${SHARD_LOG}" ] || [ "${ran}" = 0 ] || printf'),
            ("skipped call still runs", "r", '[ "${ran}" = 1 ]\n}', 'true\n}'),
            ("shard exit code swallowed", "r", 'exit "${EXIT_CODE}"', 'exit 0'),
            ("summary mismatch ignored", "m", "if not _is_int(got) or got != want:", "if False:"),
            ("sequence gap ignored", "m", "if not _is_int(seq) or seq != idx:", "if False:"),
            ("orphan result ignored", "m", "if Counter(map(_entry_tuple, ran_entries + [e for _, e in inlines])) != Counter(map(_entry_tuple, checks)):", "if False:"),
            ("shard count not enforced", "m", "if expected_shards is not None and shard_count != expected_shards:", "if False:"),
            ("warning ids not printed", "m", "if warned_ids:", "if False:"),
            ("merge failure swallowed", "l", '--output "${report_path}"\n', '--output "${report_path}" || true\n'),
            ("merge step skipped", "l", "- name: Merge static regression checks\n", "- name: Merge static regression checks\n        if: false\n"),
            ("download step skipped", "l", "- name: Download shard reports\n", "- name: Download shard reports\n        if: false\n"),
            ("shard result gate passes", "l", 'exit 1\n          fi', 'exit 0\n          fi'),
            ("download continue-on-error", "l", "- name: Download shard reports\n", "- name: Download shard reports\n        continue-on-error: true\n"),
            ("aggregate job renamed", "l", "name: Clean-install regression (static)\n    needs:", "name: Regression merged\n    needs:"),
            ("matrix fail-fast enabled", "l", "fail-fast: false", "fail-fast: true"),
        ]
        sources = {"r": r_txt, "s": s_txt, "m": m_txt, "l": l_txt}
        for label, target, old, new in mutations:
            count = sources[target].count(old)
            if count < 1 or (target != "s" and count != 1):
                print(f"FAIL: R515 mutation anchor matches {count} times: {label}", file=sys.stderr)
                return 1
            mutant = {**sources, target: sources[target].replace(old, new)}
            try:
                if target == "l":
                    check_lint(mutant["l"])
                else:
                    check_fixture_behavior(mutant["r"], mutant["s"], h_txt, mutant["m"])
                    check_real_n8_ownership(seq_calls, mutant["s"], h_txt)
            except (AssertionError, subprocess.CalledProcessError) as exc:
                if "--show-mutations" in sys.argv[1:]:
                    print(f"  caught: {label}: {str(exc)[:200]!r}")
                continue
            print(f"FAIL: R515 mutation not caught: {label}", file=sys.stderr)
            return 1
        print(f"PASS: R515 sharding behavioral suite ({total_calls} static check statements each owned by one of 8 shards; {len(mutations)} mutations rejected)")
        return 0

    print(f"PASS: R515 sharding behavioral suite ({total_calls} static check statements each owned by one of 8 shards)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
