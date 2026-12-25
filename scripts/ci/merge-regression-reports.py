#!/usr/bin/env python3
"""Merge N sharded static regression JSON reports fail-closed into one canonical report."""

from __future__ import annotations

import argparse
from collections import Counter
import datetime as dt
import json
import os
import pathlib
import sys

SCRIPT_NAME = "scripts/test/regression-check-kakao.sh"
STATUS_RANK = {"PASS": 0, "WARN": 1, "FAIL": 2}


class MergeError(ValueError):
    """Raised when shard reports violate any completeness or consistency invariant."""


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_check_entry(entry: object, where: str) -> dict[str, str]:
    if not isinstance(entry, dict):
        raise MergeError(f"{where}: check entry must be an object")
    cid, status, ts, desc = entry.get("id"), entry.get("status"), entry.get("timestamp"), entry.get("description")
    if not isinstance(cid, str) or not cid:
        raise MergeError(f"{where}: check id must be a non-empty string")
    if status not in STATUS_RANK:
        raise MergeError(f"{where}: invalid status {status!r}")
    if not isinstance(ts, str) or not ts:
        raise MergeError(f"{where}: timestamp must be a non-empty string")
    if not isinstance(desc, str):
        raise MergeError(f"{where}: description must be a string")
    return {"id": cid, "status": status, "timestamp": ts, "description": desc}


def _entry_tuple(entry: dict[str, str]) -> tuple[str, str, str, str]:
    return (entry["id"], entry["status"], entry["timestamp"], entry["description"])


def _parse_shard_report(path: pathlib.Path) -> dict[str, object]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise MergeError(f"{path}: unreadable or invalid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise MergeError(f"{path}: root must be a JSON object")
    if raw.get("script") != SCRIPT_NAME:
        raise MergeError(f"{path}: unexpected script {raw.get('script')!r}")
    mode = raw.get("mode")
    if not isinstance(mode, str) or mode != "--static":
        raise MergeError(f"{path}: mode must be '--static', got {mode!r}")
    git_commit = raw.get("git_commit")
    if not isinstance(git_commit, str) or not git_commit:
        raise MergeError(f"{path}: git_commit must be a non-empty string")
    git_dirty = raw.get("git_dirty")
    if not isinstance(git_dirty, bool):
        raise MergeError(f"{path}: git_dirty must be boolean")
    started_at, ended_at = raw.get("started_at"), raw.get("ended_at")
    if not isinstance(started_at, str) or not started_at or not isinstance(ended_at, str) or not ended_at:
        raise MergeError(f"{path}: started_at and ended_at must be non-empty strings")

    shard = raw.get("shard")
    if not isinstance(shard, dict):
        raise MergeError(f"{path}: missing 'shard' metadata object")
    index, count = shard.get("index"), shard.get("count")
    if not _is_int(index) or not _is_int(count) or count < 1 or not (1 <= index <= count):
        raise MergeError(f"{path}: invalid shard index/count ({index!r}/{count!r})")

    raw_checks = raw.get("checks")
    if not isinstance(raw_checks, list):
        raise MergeError(f"{path}: 'checks' must be a list")
    checks = [_validate_check_entry(c, f"{path}:checks[{i}]") for i, c in enumerate(raw_checks)]

    summary = raw.get("summary")
    if not isinstance(summary, dict):
        raise MergeError(f"{path}: missing 'summary' object")
    expected_summary = {
        "pass": sum(1 for c in checks if c["status"] == "PASS"),
        "fail": sum(1 for c in checks if c["status"] == "FAIL"),
        "warn": sum(1 for c in checks if c["status"] == "WARN"),
        "total": len(checks),
    }
    for key, want in expected_summary.items():
        got = summary.get(key)
        if not _is_int(got) or got != want:
            raise MergeError(f"{path}: summary.{key}={got!r} disagrees with checks ({want})")

    raw_calls = raw.get("sharded_calls")
    if not isinstance(raw_calls, list) or not raw_calls:
        raise MergeError(f"{path}: 'sharded_calls' must be a non-empty list")
    calls: list[dict[str, object]] = []
    ran_entries: list[dict[str, str]] = []
    for idx, call in enumerate(raw_calls, start=1):
        if not isinstance(call, dict):
            raise MergeError(f"{path}:sharded_calls[{idx - 1}] must be an object")
        seq, cid, ran = call.get("seq"), call.get("id"), call.get("ran")
        if not _is_int(seq) or seq != idx:
            raise MergeError(f"{path}:sharded_calls[{idx - 1}] expected seq={idx}, got {seq!r}")
        if not isinstance(cid, str) or not cid:
            raise MergeError(f"{path}:sharded_calls[{idx - 1}] id must be a non-empty string")
        if not isinstance(ran, bool):
            raise MergeError(f"{path}:sharded_calls[{idx - 1}] ran must be boolean")
        if ran:
            validated = _validate_check_entry(call, f"{path}:sharded_calls[{idx - 1}]")
            if validated["id"] != cid:
                raise MergeError(f"{path}:sharded_calls[{idx - 1}] id mismatch")
            ran_entries.append(validated)
            calls.append({"seq": seq, "id": cid, "ran": True, "entry": validated})
        else:
            calls.append({"seq": seq, "id": cid, "ran": False, "entry": None})

    raw_inline = raw.get("inline_checks")
    if not isinstance(raw_inline, list):
        raise MergeError(f"{path}: 'inline_checks' must be a list")
    inlines: list[tuple[int, dict[str, str]]] = []
    for i, item in enumerate(raw_inline):
        entry = _validate_check_entry(item, f"{path}:inline_checks[{i}]")
        after_seq = item.get("after_seq")
        if not _is_int(after_seq) or not 0 <= after_seq <= len(calls):
            raise MergeError(f"{path}:inline_checks[{i}] invalid after_seq {after_seq!r}")
        inlines.append((after_seq, entry))
    if Counter(map(_entry_tuple, ran_entries + [e for _, e in inlines])) != Counter(map(_entry_tuple, checks)):
        raise MergeError(f"{path}: checks list does not equal ran sharded_calls + inline_checks")

    return {
        "mode": mode, "git_commit": git_commit, "git_dirty": git_dirty,
        "started_at": started_at, "ended_at": ended_at,
        "shard_index": index, "shard_count": count,
        "sharded_calls": calls, "inline_checks": inlines,
    }


def merge_reports(paths: list[pathlib.Path], expected_shards: int | None = None) -> dict[str, object]:
    if expected_shards is not None and (not _is_int(expected_shards) or expected_shards < 1):
        raise MergeError(f"expected_shards must be >= 1, got {expected_shards!r}")
    if not paths:
        raise MergeError("no shard report files found (crashed or missing shards)")

    parsed = [_parse_shard_report(p) for p in paths]
    counts = sorted({int(r["shard_count"]) for r in parsed})
    if len(counts) != 1:
        raise MergeError(f"conflicting shard counts across reports: {counts}")
    shard_count = counts[0]
    if expected_shards is not None and shard_count != expected_shards:
        raise MergeError(f"expected {expected_shards} shards, reports declare {shard_count}")

    by_index: dict[int, list[dict[str, object]]] = {}
    for r in parsed:
        by_index.setdefault(int(r["shard_index"]), []).append(r)
    duplicates = sorted(k for k, v in by_index.items() if len(v) > 1)
    if duplicates:
        raise MergeError(f"duplicate shard report(s) for shard index: {duplicates}")
    missing = [k for k in range(1, shard_count + 1) if k not in by_index]
    if missing:
        raise MergeError(f"missing shard report(s) for shard index: {missing} (of 1..{shard_count})")

    ordered = [by_index[k][0] for k in range(1, shard_count + 1)]
    commits = sorted({str(r["git_commit"]) for r in ordered})
    if len(commits) != 1:
        raise MergeError(f"git_commit differs across shards: {commits}")
    modes = sorted({str(r["mode"]) for r in ordered})
    if len(modes) != 1:
        raise MergeError(f"mode differs across shards: {modes}")

    ref_map = [(c["seq"], c["id"]) for c in ordered[0]["sharded_calls"]]
    for r in ordered[1:]:
        cur_map = [(c["seq"], c["id"]) for c in r["sharded_calls"]]
        if cur_map != ref_map:
            raise MergeError(f"sequence->id map differs between shard 1 and shard {r['shard_index']}")

    chosen_sharded: dict[int, dict[str, str]] = {}
    for pos, (seq, cid) in enumerate(ref_map):
        runners = [
            (int(r["shard_index"]), r["sharded_calls"][pos]["entry"])
            for r in ordered if r["sharded_calls"][pos]["ran"]
        ]
        if not runners:
            raise MergeError(f"sequence {seq} ({cid}) ran in 0 shards")
        if len(runners) > 1:
            idxs = [idx for idx, _ in runners]
            raise MergeError(f"sequence {seq} ({cid}) ran in multiple shards: {idxs}")
        chosen_sharded[int(seq)] = runners[0][1]

    # D2: Inline ok/bad/warn blocks run in every shard; deduplicate by (id, description)
    # with worst status (FAIL > WARN > PASS) winning so a shard-local failure cannot hide.
    # Cost: identical inline (id, description) collapses to 1 row; escape hatch: use check().
    inline_dedup: dict[tuple[str, str], tuple[int, dict[str, str]]] = {}
    for r in ordered:
        for after_seq, entry in r["inline_checks"]:
            key = (entry["id"], entry["description"])
            if key not in inline_dedup:
                inline_dedup[key] = (after_seq, dict(entry))
            else:
                prev_after, prev_entry = inline_dedup[key]
                if STATUS_RANK[entry["status"]] > STATUS_RANK[prev_entry["status"]]:
                    inline_dedup[key] = (prev_after, dict(entry))

    inlines_by_after: dict[int, list[dict[str, str]]] = {}
    for after_seq, entry in inline_dedup.values():
        inlines_by_after.setdefault(after_seq, []).append(entry)

    merged_checks: list[dict[str, str]] = list(inlines_by_after.get(0, ()))
    for seq, _ in ref_map:
        merged_checks.append(chosen_sharded[int(seq)])
        merged_checks.extend(inlines_by_after.get(int(seq), ()))

    npass = sum(1 for c in merged_checks if c["status"] == "PASS")
    nfail = sum(1 for c in merged_checks if c["status"] == "FAIL")
    nwarn = sum(1 for c in merged_checks if c["status"] == "WARN")
    now_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return {
        "test_run_id": f"{now_id}-merged-{os.getpid()}",
        "script": SCRIPT_NAME,
        "mode": modes[0],
        "started_at": min(str(r["started_at"]) for r in ordered),
        "ended_at": max(str(r["ended_at"]) for r in ordered),
        "git_commit": commits[0],
        "git_dirty": any(bool(r["git_dirty"]) for r in ordered),
        "shard_count": shard_count,
        "summary": {"pass": npass, "fail": nfail, "warn": nwarn, "total": len(merged_checks)},
        "checks": merged_checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=pathlib.Path, help="directory containing shard *.json reports")
    parser.add_argument("--output", type=pathlib.Path, help="output path for merged JSON report")
    parser.add_argument("--expected-shards", type=int, help="require shard count N to equal this value")
    parser.add_argument("reports", nargs="*", type=pathlib.Path, help="explicit shard report JSON paths")
    args = parser.parse_args(argv)

    if args.output is not None and args.output.exists():
        args.output.unlink()

    paths = list(args.reports)
    if args.dir is not None:
        if args.dir.is_dir():
            paths.extend(sorted(p for p in args.dir.rglob("*.json") if p.is_file()))
        elif args.dir.exists():
            print(f"ERROR: --dir is not a directory: {args.dir}", file=sys.stderr)
            return 2

    try:
        merged = merge_reports(paths, expected_shards=args.expected_shards)
    except MergeError as exc:
        print(f"ERROR: regression shard merge failed closed: {exc}", file=sys.stderr)
        return 2

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(merged, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    summary = merged["summary"]
    print(f"  merged {len(paths)} shards: passed {summary['pass']}   failed {summary['fail']}   warnings {summary['warn']}   total {summary['total']}")
    warned_ids = [c["id"] for c in merged["checks"] if c["status"] == "WARN"]
    if warned_ids:
        print(f"  warnings: {' '.join(warned_ids)}")
    failed_ids = [c["id"] for c in merged["checks"] if c["status"] == "FAIL"]
    if failed_ids:
        print(f"  regressions: {' '.join(failed_ids)}")
        return min(len(failed_ids), 125)
    print("  no known bug reappeared")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
