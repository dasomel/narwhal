#!/usr/bin/env python3
"""R449: Portal in-cluster Kaniko build inputs, credential-safe Gitea API, and digest pins (#362).

Verifies:
1. portal/scripts/kaniko-build.sh passes Gitea API auth via `curl --config -` stdin
   (never `-u`/`--user` on argv), keeps the EXIT cleanup trap active, excludes
   `build-evidence` from rsync, validates Dockerfile FROM and Kaniko Job image
   `@sha256:<64 hex>` digest pins BEFORE applying the Job, reads lockfile/Dockerfile
   from the committed git revision via `:./` (monorepo-safe), fails closed on Gitea
   API errors, retries only HTTP 000 (bounded, max 3; a non-zero curl exit never counts as a 2xx), gates `COPY --from=<image>`
   by the same digest pin as FROM, builds the Gitea default-branch head under --skip-push
   (never the monorepo HEAD), and records `dockerfileSha256`, `baseImages`, and `imageDigestRef`
   in `build-evidence/<HARBOR_TAG>.json`.
2. portal/scripts/check-supply-chain-policy.mjs rejects unpinned Dockerfile FROM
   and deploy/kaniko-build-job.yaml image references, and a lockfile that holds an
   @opentelemetry/core version affected by GHSA-773w-m6cf-ww8g (#1133).
3. .github/workflows/portal-license-and-sbom.yml triggers on all digest-pinned files
   checked by check-supply-chain-policy.mjs.
4. Operator docs (`docs/common/developer-kaniko-builds.md`, `portal/README.md`,
   `portal/README-ko.md`) no longer document `narwhal-portal:latest`.

Under --mutation-verify, proves every invariant rejects a targeted mutation for
the expected reason without modifying any tracked file on disk.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import yaml

KANIKO_SCRIPT = Path("portal/scripts/kaniko-build.sh")
KANIKO_JOB = Path("portal/deploy/kaniko-build-job.yaml")
POLICY_SCRIPT = Path("portal/scripts/check-supply-chain-policy.mjs")
WORKFLOW = Path(".github/workflows/portal-license-and-sbom.yml")
DOC_DEV = Path("docs/common/developer-kaniko-builds.md")
DOC_README_EN = Path("portal/README.md")
DOC_README_KO = Path("portal/README-ko.md")

DOCKERFILES = (
    Path("portal/Dockerfile"),
    Path("portal/Dockerfile.dev"),
    Path("portal/deploy/tuning-job.Dockerfile"),
)

REQUIRED_WORKFLOW_PATHS = (
    "portal/Dockerfile",
    "portal/Dockerfile.dev",
    "portal/deploy/tuning-job.Dockerfile",
    "portal/deploy/kaniko-build-job.yaml",
    "portal/scripts/check-supply-chain-policy.mjs",
)

EXPECTED_DIGEST = "sha256:" + "a" * 64
TEST_PASSWORD = "s3cret-gitea-test-pass"


def _write_exec(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _run_policy_in_temp(
    root: Path,
    policy_src: str,
    overrides: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run check-supply-chain-policy.mjs in an isolated temp tree."""
    overrides = overrides or {}
    with tempfile.TemporaryDirectory(prefix="r449-policy-") as td:
        base = Path(td)
        portal_dir = base / "portal"
        wf_dir = base / ".github" / "workflows"
        wf_dir.mkdir(parents=True, exist_ok=True)

        # Copy portal-*.yml and dependabot.yml for checks 1a/1b/3.
        for wf in (root / ".github" / "workflows").glob("portal-*.yml"):
            shutil.copy2(wf, wf_dir / wf.name)
        dep = root / ".github" / "dependabot.yml"
        if dep.exists():
            shutil.copy2(dep, base / ".github" / "dependabot.yml")

        rel_files = [
            "pnpm-workspace.yaml",
            "scripts/check-lockfile-cooling.mjs",
            "Dockerfile",
            "Dockerfile.dev",
            "deploy/tuning-job.Dockerfile",
            "deploy/kaniko-build-job.yaml",
            "pnpm-lock.yaml",
        ]
        for rel in rel_files:
            dst = portal_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if rel in overrides:
                dst.write_text(overrides[rel], encoding="utf-8")
            else:
                shutil.copy2(root / "portal" / rel, dst)

        pol_path = portal_dir / "scripts" / "check-supply-chain-policy.mjs"
        pol_path.parent.mkdir(parents=True, exist_ok=True)
        pol_path.write_text(policy_src, encoding="utf-8")

        return subprocess.run(
            ["node", "scripts/check-supply-chain-policy.mjs"],
            cwd=portal_dir,
            capture_output=True,
            text=True,
            check=False,
        )


def _run_kaniko_stub(
    kaniko_src: str,
    job_yaml_src: str,
    dockerfile_src: str,
    *,
    gitea_repo_http: str = "200",
    dirty_lockfile: bool = False,
    gitea_branch_http: str = "200",
    gitea_raw_http: str = "200",
    raw_partial_rc: int = 0,
    default_branch: str = "main",
    retry_sleep: str = "0",
) -> dict[str, object]:
    """Execute kaniko-build.sh --skip-push in a monorepo layout with stub CLIs.

    gitea_repo_http is a comma-separated sequence of HTTP codes for the repo-existence
    call (last one repeats). The stub Gitea is a separate git repo with the files at its
    root, so its head SHA differs from the monorepo HEAD. raw_partial_rc != 0 makes the
    stub emit a truncated pnpm-lock.yaml body, print 200, then exit with that curl rc.
    default_branch is what the repo API reports and the only branch the stub serves.
    """
    with tempfile.TemporaryDirectory(prefix="r449-kaniko-") as td:
        base = Path(td)
        mono = base / "repo"
        portal = mono / "portal"
        stub_bin = base / "bin"
        logs_dir = base / "logs"
        stub_bin.mkdir()
        logs_dir.mkdir()
        (portal / "scripts").mkdir(parents=True)
        (portal / "deploy").mkdir(parents=True)

        committed_lockfile = "lockfileVersion: '9.0'\n# committed\n"
        (portal / "pnpm-lock.yaml").write_text(committed_lockfile, encoding="utf-8")
        (portal / "Dockerfile").write_text(dockerfile_src, encoding="utf-8")
        (portal / "deploy" / "kaniko-build-job.yaml").write_text(job_yaml_src, encoding="utf-8")

        script_path = portal / "scripts" / "kaniko-build.sh"
        _write_exec(script_path, kaniko_src)
        _write_exec(portal / "scripts" / "harbor-kaniko-setup.sh", "#!/usr/bin/env bash\nexit 0\n")

        # Initialize a monorepo git repo (git root is parent of portal/) to exercise `:./` lookup.
        git_env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@local",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@local",
        }
        subprocess.run(["git", "init", "-b", "main"], cwd=mono, check=True, capture_output=True)
        subprocess.run(["git", "add", "portal/pnpm-lock.yaml", "portal/Dockerfile"], cwd=mono, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "seed"], cwd=mono, check=True, capture_output=True, env=git_env)
        mono_head_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=mono, check=True, capture_output=True, text=True
        ).stdout.strip()

        gitea_repo = base / "gitea-repo"
        gitea_repo.mkdir()
        (gitea_repo / "pnpm-lock.yaml").write_text(committed_lockfile, encoding="utf-8")
        (gitea_repo / "Dockerfile").write_text(dockerfile_src, encoding="utf-8")
        subprocess.run(["git", "init", "-b", "main"], cwd=gitea_repo, check=True, capture_output=True)
        subprocess.run(["git", "add", "pnpm-lock.yaml", "Dockerfile"], cwd=gitea_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "gitea head"], cwd=gitea_repo, check=True, capture_output=True, env=git_env)
        head_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=gitea_repo, check=True, capture_output=True, text=True
        ).stdout.strip()
        (base / "repo-http-seq").write_text("\n".join(gitea_repo_http.split(",")) + "\n", encoding="utf-8")

        if dirty_lockfile:
            (portal / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n# DIRTY\n", encoding="utf-8")

        pw_b64 = base64.b64encode(TEST_PASSWORD.encode("utf-8")).decode("ascii")

        # Stub kubectl
        _write_exec(
            stub_bin / "kubectl",
            f"""#!/usr/bin/env bash
set -euo pipefail
LOG="{logs_dir}/kubectl.log"
printf '%s\\n' "$*" >> "$LOG"
case "${{1:-}}" in
  cluster-info) exit 0 ;;
  config) echo "stub-ctx"; exit 0 ;;
  get)
    case "${{2:-}}" in
      secret) printf '%s' "{pw_b64}"; exit 0 ;;
      job) exit 1 ;;
      pods)
        if [[ "$*" == *"status.phase=Succeeded"* ]]; then
          printf '%s' "{EXPECTED_DIGEST}"
        else
          printf 'Succeeded'
        fi
        exit 0
        ;;
    esac
    ;;
  rollout) exit 0 ;;
  apply)
    cat > "{logs_dir}/applied.yaml"
    exit 0
    ;;
  wait) exit 0 ;;
esac
exit 0
""",
        )

        # Stub curl: logs every argv + stdin (when --config - is used)
        _write_exec(
            stub_bin / "curl",
            f"""#!/usr/bin/env bash
set -euo pipefail
printf 'ARGS:%s\\n' "$*" >> "{logs_dir}/curl-argv.log"
is_config_stdin=0
prev=""
for a in "$@"; do
  if [[ "$prev" == "--config" && "$a" == "-" ]]; then
    is_config_stdin=1
  fi
  prev="$a"
done
if [[ "$is_config_stdin" -eq 1 ]]; then
  cat >> "{logs_dir}/curl-stdin.log"
fi
if [[ "$*" == *"/api/healthz"* ]]; then
  exit 0
fi
out_file=""
prev=""
for a in "$@"; do
  if [[ "$prev" == "-o" ]]; then out_file="$a"; fi
  prev="$a"
done
if [[ "$*" == *"/raw/"* ]]; then
  url="${{!#}}"
  rel="${{url#*/raw/}}"
  rel="${{rel%%\?*}}"
  ref="${{url#*ref=}}"
  if [[ "{gitea_raw_http}" == "200" ]] && git -C "{gitea_repo}" show "$ref:$rel" > "$out_file" 2>/dev/null; then
    if [[ "{raw_partial_rc}" -ne 0 && "$rel" == "pnpm-lock.yaml" ]]; then
      head -c 8 "$out_file" > "$out_file.part" && mv "$out_file.part" "$out_file"
      printf '200'
      exit {raw_partial_rc}
    fi
    printf '200'
  else
    printf '404'
  fi
  exit 0
fi
if [[ "$*" == *"/branches/"* ]]; then
  if [[ "$*" != *"/branches/{default_branch}"* ]]; then
    printf '404'
    exit 0
  fi
  if [[ "{gitea_branch_http}" == "200" ]]; then
    printf '{{"name":"{default_branch}","commit":{{"id":"{head_sha}"}}}}' > "$out_file"
  fi
  printf '%s' "{gitea_branch_http}"
  exit 0
fi
if [[ "$*" == *"/api/v1/repos/"* ]]; then
  n=$(( $(cat "{base}/repo-calls" 2>/dev/null || echo 0) + 1 ))
  echo "$n" > "{base}/repo-calls"
  code="$(sed -n "${{n}}p" "{base}/repo-http-seq")"
  [[ -n "$code" ]] || code="$(tail -n 1 "{base}/repo-http-seq")"
  if [[ "$code" == "200" && "$out_file" != "/dev/null" ]]; then
    printf '{{"default_branch":"{default_branch}"}}' > "$out_file"
  fi
  printf '%s' "$code"
  exit 0
fi
if [[ "$*" == *"/api/v1/user/repos"* ]]; then
  printf '201'
  exit 0
fi
exit 0
""",
        )

        evidence_path = base / "evidence.json"
        env = {
            **os.environ,
            "PATH": f"{stub_bin}:{os.environ.get('PATH', '')}",
            "BUILD_EVIDENCE_PATH": str(evidence_path),
            "GITEA_HTTP_RETRY_SLEEP": retry_sleep,
        }
        proc = subprocess.run(
            ["bash", str(script_path), "--skip-push"],
            cwd=portal,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

        applied = (logs_dir / "applied.yaml").read_text(encoding="utf-8") if (logs_dir / "applied.yaml").exists() else None
        curl_argv = (logs_dir / "curl-argv.log").read_text(encoding="utf-8") if (logs_dir / "curl-argv.log").exists() else ""
        curl_stdin = (logs_dir / "curl-stdin.log").read_text(encoding="utf-8") if (logs_dir / "curl-stdin.log").exists() else ""
        evidence = json.loads(evidence_path.read_text(encoding="utf-8")) if evidence_path.exists() else None

        return {
            "rc": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "head_sha": head_sha,
            "mono_head_sha": mono_head_sha,
            "repo_calls": int((base / "repo-calls").read_text(encoding="utf-8").strip()) if (base / "repo-calls").exists() else 0,
            "committed_lockfile_sha256": hashlib.sha256(committed_lockfile.encode("utf-8")).hexdigest(),
            "committed_dockerfile_sha256": hashlib.sha256(dockerfile_src.encode("utf-8")).hexdigest(),
            "applied": applied,
            "curl_argv": curl_argv,
            "curl_stdin": curl_stdin,
            "evidence": evidence,
        }


def check_all(
    root: Path,
    kaniko_src: str,
    job_yaml_src: str,
    policy_src: str,
    workflow_src: str,
    doc_dev_src: str,
    doc_en_src: str,
    doc_ko_src: str,
) -> None:
    # 1. Static credential & cleanup invariants on kaniko-build.sh
    assert "GITEA_AUTH=" not in kaniko_src, "kaniko-build.sh must not define GITEA_AUTH argv credentials"
    for idx, line in enumerate(kaniko_src.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if re.search(r"\bcurl\b", line):
            assert not re.search(r"(?:^|\s)(?:-u|--user)(?:\s|=|$)", line), (
                f"kaniko-build.sh:{idx} passes curl -u/--user on argv"
            )
            assert "GITEA_ADMIN_PASSWORD" not in line, (
                f"kaniko-build.sh:{idx} interpolates GITEA_ADMIN_PASSWORD into curl line"
            )
    assert "curl --config -" in kaniko_src, "kaniko-build.sh must pass curl credentials via --config - stdin"
    assert "trap cleanup_all EXIT" in kaniko_src, "kaniko-build.sh must install trap cleanup_all EXIT"
    assert "trap - EXIT" not in kaniko_src, "kaniko-build.sh must not clear the EXIT cleanup trap with trap - EXIT"
    assert 'show "${BUILD_GIT_SHA}:./pnpm-lock.yaml"' in kaniko_src and 'show "${BUILD_GIT_SHA}:./Dockerfile"' in kaniko_src, (
        "kaniko-build.sh push path must read lockfile/Dockerfile via git show <sha>:./path (monorepo layout)"
    )
    assert "D-KANIKO-SKIP-PUSH-SHA" in kaniko_src, "kaniko-build.sh must record D-KANIKO-SKIP-PUSH-SHA"
    assert "--exclude='build-evidence'" in kaniko_src, "kaniko-build.sh rsync must exclude build-evidence"

    # 2. Behavioral: check-supply-chain-policy.mjs passes on real files and rejects unpinned refs
    res_ok = _run_policy_in_temp(root, policy_src)
    assert res_ok.returncode == 0, f"check-supply-chain-policy.mjs failed on real files: {res_ok.stderr}"

    real_df = (root / "portal/Dockerfile").read_text(encoding="utf-8")
    unpinned_df = re.sub(r"@sha256:[0-9a-f]{64}", "", real_df, count=1)
    res_unpinned_df = _run_policy_in_temp(root, policy_src, {"Dockerfile": unpinned_df})
    assert res_unpinned_df.returncode != 0 and "unpinned base image" in res_unpinned_df.stderr, (
        f"check-supply-chain-policy.mjs failed to reject unpinned Dockerfile FROM: rc={res_unpinned_df.returncode} err={res_unpinned_df.stderr!r}"
    )

    real_df_dev = (root / "portal/Dockerfile.dev").read_text(encoding="utf-8")
    unpinned_df_dev = re.sub(r"@sha256:[0-9a-f]{64}", "", real_df_dev, count=1)
    res_unpinned_dev = _run_policy_in_temp(root, policy_src, {"Dockerfile.dev": unpinned_df_dev})
    assert res_unpinned_dev.returncode != 0 and "unpinned base image" in res_unpinned_dev.stderr, (
        f"check-supply-chain-policy.mjs failed to reject unpinned Dockerfile.dev FROM: rc={res_unpinned_dev.returncode} err={res_unpinned_dev.stderr!r}"
    )

    real_df_tune = (root / "portal/deploy/tuning-job.Dockerfile").read_text(encoding="utf-8")
    unpinned_df_tune = re.sub(r"@sha256:[0-9a-f]{64}", "", real_df_tune, count=1)
    res_unpinned_tune = _run_policy_in_temp(root, policy_src, {"deploy/tuning-job.Dockerfile": unpinned_df_tune})
    assert res_unpinned_tune.returncode != 0 and "unpinned base image" in res_unpinned_tune.stderr, (
        f"check-supply-chain-policy.mjs failed to reject unpinned tuning-job.Dockerfile FROM: rc={res_unpinned_tune.returncode} err={res_unpinned_tune.stderr!r}"
    )

    unpinned_job = re.sub(r"@sha256:[0-9a-f]{64}", "", job_yaml_src, count=1)
    res_unpinned_job = _run_policy_in_temp(root, policy_src, {"deploy/kaniko-build-job.yaml": unpinned_job})
    assert res_unpinned_job.returncode != 0 and "unpinned image" in res_unpinned_job.stderr, (
        f"check-supply-chain-policy.mjs failed to reject unpinned kaniko-build-job.yaml image: rc={res_unpinned_job.returncode} err={res_unpinned_job.stderr!r}"
    )

    # GHSA-773w-m6cf-ww8g: both affected ranges, their boundaries and the other key shapes.
    core = "@opentelemetry/core@"
    tarball = f"{core}https://registry.npmjs.org/@opentelemetry/core/-/core-"
    core_cases = [(f"'{core}{v}'", True) for v in ("2.3.0", "2.12.1", "3.0.0", "3.1.2", "3.1.0-dev.0", "3.1.2+b")]
    core_cases += [(f"'{core}{v}'", False) for v in ("2.2.0", "2.2.9", "2.12.2", "3.2.0")]
    core_cases += [
        (f"'{core}3.1.1(@opentelemetry/api@1.10.0)'", True),
        (f'"{core}3.1.2"', True),
        (f"{core}3.1.2", True),
        (f"'{tarball}3.1.2.tgz'", True),
        (f"'{tarball}3.2.0.tgz'", False),
    ]
    for key, vulnerable in core_cases:
        res = _run_policy_in_temp(root, policy_src, {"pnpm-lock.yaml": f"packages:\n\n  {key}:\n    resolution: {{}}\n"})
        assert (res.returncode != 0 and "GHSA-773w-m6cf-ww8g" in res.stderr) if vulnerable else res.returncode == 0, (
            f"vulnerable @opentelemetry/core check is wrong for {key}: rc={res.returncode} err={res.stderr!r}"
        )

    # 3. Behavioral: kaniko-build.sh normal monorepo --skip-push run (with dirty working-tree lockfile)
    run_ok = _run_kaniko_stub(kaniko_src, job_yaml_src, real_df, gitea_repo_http="200", dirty_lockfile=True)
    assert f"ref={run_ok['head_sha']}" in str(run_ok["curl_argv"]), (
        "sourceRevision mismatch: --skip-push must read raw files at the Gitea head, not the monorepo HEAD"
    )
    assert run_ok["rc"] == 0, (
        f"kaniko-build.sh --skip-push failed in monorepo layout: rc={run_ok['rc']} stderr={run_ok['stderr']!r}"
    )
    assert TEST_PASSWORD not in str(run_ok["curl_argv"]), (
        f"kaniko-build.sh leaked password in curl argv: {run_ok['curl_argv']!r}"
    )
    assert f'user = "gitea-admin:{TEST_PASSWORD}"' in str(run_ok["curl_stdin"]), (
        "kaniko-build.sh did not pass Gitea credentials via curl --config - stdin"
    )
    assert run_ok["applied"] is not None, "kaniko-build.sh did not apply rendered Job YAML"
    assert ":latest" not in str(run_ok["applied"]), "rendered Job YAML must not reference :latest"

    ev = run_ok["evidence"]
    assert isinstance(ev, dict), "build-evidence JSON was not written"
    assert ev.get("schemaVersion") == 1, f"unexpected schemaVersion: {ev.get('schemaVersion')!r}"
    assert run_ok["head_sha"] != run_ok["mono_head_sha"], "test setup: Gitea head must differ from monorepo HEAD"
    assert ev.get("sourceRevision") == run_ok["head_sha"], "sourceRevision mismatch (skip-push must build the Gitea head)"
    skip_block = kaniko_src.split('if [[ "${SKIP_PUSH}" == "true" ]]; then', 1)[1].split("\nelse\n", 1)[0]
    skip_code = "\n".join(ln for ln in skip_block.splitlines() if not ln.strip().startswith("#"))
    assert "rev-parse" not in skip_code and "REPO_ROOT" not in skip_code, (
        "sourceRevision mismatch risk: the --skip-push block must not derive BUILD_GIT_SHA from REPO_ROOT"
    )
    assert ev.get("lockfileSha256") == run_ok["committed_lockfile_sha256"], (
        "lockfileSha256 must match committed git blob, not dirty working tree"
    )
    assert ev.get("dockerfileSha256") == run_ok["committed_dockerfile_sha256"], (
        "build-evidence missing or mismatched dockerfileSha256"
    )
    base_images = ev.get("baseImages")
    assert isinstance(base_images, list) and len(base_images) == 1 and all(
        re.match(r"^[^@\s]+@sha256:[0-9a-f]{64}$", b) for b in base_images
    ), f"build-evidence baseImages invalid: {base_images!r}"
    assert re.match(r"^gcr\.io/kaniko-project/executor:[^@\s]+@sha256:[0-9a-f]{64}$", str(ev.get("builderImage", ""))), (
        f"build-evidence builderImage not digest-pinned: {ev.get('builderImage')!r}"
    )
    assert re.match(r"^alpine/git:[^@\s]+@sha256:[0-9a-f]{64}$", str(ev.get("gitHelperImage", ""))), (
        f"build-evidence gitHelperImage not digest-pinned: {ev.get('gitHelperImage')!r}"
    )
    assert ev.get("imageDigest") == EXPECTED_DIGEST, f"imageDigest mismatch: {ev.get('imageDigest')!r}"
    expected_ref_prefix = "harbor.local.narwhal.internal/library/narwhal-portal"
    assert ev.get("imageRef") == f"{expected_ref_prefix}:{run_ok['head_sha']}", (
        f"imageRef mismatch: {ev.get('imageRef')!r}"
    )
    assert ev.get("imageDigestRef") == f"{expected_ref_prefix}@{EXPECTED_DIGEST}", (
        f"build-evidence imageDigestRef missing or wrong: {ev.get('imageDigestRef')!r}"
    )
    assert ev.get("sbom") == {"status": "not-generated"}, f"sbom status mismatch: {ev.get('sbom')!r}"
    assert ev.get("signature") == {"status": "not-signed"}, f"signature status mismatch: {ev.get('signature')!r}"

    # 4. Behavioral fail-closed checks on kaniko-build.sh (must fail BEFORE kubectl apply)
    run_bad_df = _run_kaniko_stub(kaniko_src, job_yaml_src, unpinned_df)
    assert run_bad_df["rc"] != 0 and run_bad_df["applied"] is None, (
        "kaniko-build.sh failed to reject unpinned Dockerfile FROM before kubectl apply"
    )

    run_bad_job = _run_kaniko_stub(kaniko_src, unpinned_job, real_df)
    assert run_bad_job["rc"] != 0 and run_bad_job["applied"] is None, (
        "kaniko-build.sh failed to reject unpinned Job builder/git-helper image before kubectl apply"
    )

    run_gitea_500 = _run_kaniko_stub(kaniko_src, job_yaml_src, real_df, gitea_repo_http="500")
    assert run_gitea_500["rc"] != 0 and run_gitea_500["applied"] is None and "HTTP 500" in str(run_gitea_500["stderr"] + run_gitea_500["stdout"]), (
        "kaniko-build.sh failed to fail closed on Gitea API HTTP 500"
    )

    run_no_branch = _run_kaniko_stub(kaniko_src, job_yaml_src, real_df, gitea_branch_http="404")
    assert run_no_branch["rc"] != 0 and run_no_branch["applied"] is None, (
        "kaniko-build.sh --skip-push must fail closed when the Gitea main branch is missing"
    )
    run_no_raw = _run_kaniko_stub(kaniko_src, job_yaml_src, real_df, gitea_raw_http="404")
    assert run_no_raw["rc"] != 0 and run_no_raw["applied"] is None, (
        "kaniko-build.sh --skip-push must fail closed when the Gitea lockfile cannot be read"
    )

    run_partial = _run_kaniko_stub(kaniko_src, job_yaml_src, real_df, raw_partial_rc=18)
    assert run_partial["rc"] != 0 and run_partial["applied"] is None and run_partial["evidence"] is None, (
        "kaniko-build.sh --skip-push must fail closed on a truncated Gitea raw read "
        f"(HTTP 200 with curl rc=18 and a partial body): rc={run_partial['rc']}"
    )
    run_branch = _run_kaniko_stub(kaniko_src, job_yaml_src, real_df, default_branch="develop")
    assert run_branch["rc"] == 0 and run_branch["evidence"] is not None and (
        run_branch["evidence"].get("sourceRevision") == run_branch["head_sha"]
    ), f"--skip-push must build the repo default_branch head, not a hardcoded main: rc={run_branch['rc']}"
    run_bad_sleep = _run_kaniko_stub(kaniko_src, job_yaml_src, real_df, retry_sleep="abc")
    assert run_bad_sleep["rc"] != 0 and "GITEA_HTTP_RETRY_SLEEP" in str(run_bad_sleep["stderr"] + run_bad_sleep["stdout"]), (
        "kaniko-build.sh must reject a non-integer GITEA_HTTP_RETRY_SLEEP"
    )

    run_500_once = _run_kaniko_stub(kaniko_src, job_yaml_src, real_df, gitea_repo_http="500")
    assert run_500_once["repo_calls"] == 1, (
        f"gitea_http must not retry non-000 HTTP 500: calls={run_500_once['repo_calls']}"
    )
    run_000_recovers = _run_kaniko_stub(kaniko_src, job_yaml_src, real_df, gitea_repo_http="000,000,200")
    assert run_000_recovers["rc"] == 0 and run_000_recovers["repo_calls"] == 3, (
        f"gitea_http must retry HTTP 000 and recover: rc={run_000_recovers['rc']} calls={run_000_recovers['repo_calls']}"
    )
    run_000_forever = _run_kaniko_stub(kaniko_src, job_yaml_src, real_df, gitea_repo_http="000")
    assert run_000_forever["rc"] != 0 and run_000_forever["applied"] is None and run_000_forever["repo_calls"] == 3, (
        f"gitea_http must stop after 3 attempts and fail closed on HTTP 000: calls={run_000_forever['repo_calls']}"
    )

    # COPY --from=<image> must be digest-pinned unless it names an earlier stage or a stage index.
    named = re.findall(r"(?im)^\s*FROM\s+\S+\s+AS\s+(\S+)", real_df)[0]
    copy_ok_pinned = (
        real_df
        + f"\nCOPY --from=0 /a /b\nCOPY --chown=1:1 --from={named} /c /d\n"
        + "COPY --from=docker.io/library/busybox@sha256:" + "b" * 64 + " /e /f\n"
    )
    run_copy_ok = _run_kaniko_stub(kaniko_src, job_yaml_src, copy_ok_pinned)
    assert run_copy_ok["rc"] == 0, (
        f"kaniko-build.sh rejected valid COPY --from (stage name/index/pinned image): {run_copy_ok['stderr']!r}"
    )
    copy_bad = real_df + "\nCOPY --from=docker.io/library/busybox:1.36 /e /f\n"
    run_copy_bad = _run_kaniko_stub(kaniko_src, job_yaml_src, copy_bad)
    assert run_copy_bad["rc"] != 0 and run_copy_bad["applied"] is None and "COPY --from image" in str(run_copy_bad["stderr"]), (
        "kaniko-build.sh must reject an unpinned COPY --from image before kubectl apply"
    )

    # 5. CI workflow path triggers cover every digest-pinned file checked by check-supply-chain-policy.mjs
    wf = yaml.safe_load(workflow_src)
    on_block = wf.get("on") if "on" in wf else wf.get(True)
    assert isinstance(on_block, dict), "portal-license-and-sbom.yml missing on: trigger block"
    for event_name in ("push", "pull_request"):
        paths = (on_block.get(event_name) or {}).get("paths") or []
        for req in REQUIRED_WORKFLOW_PATHS:
            assert req in paths, (
                f"portal-license-and-sbom.yml on.{event_name}.paths missing {req}"
            )
    assert "node scripts/check-supply-chain-policy.mjs" in workflow_src, (
        "portal-license-and-sbom.yml must run node scripts/check-supply-chain-policy.mjs"
    )

    # 6. Docs do not prescribe mutable narwhal-portal:latest and document build-evidence
    for name, body in (
        (str(DOC_DEV), doc_dev_src),
        (str(DOC_README_EN), doc_en_src),
        (str(DOC_README_KO), doc_ko_src),
    ):
        assert "narwhal-portal:latest" not in body, f"{name} still documents mutable narwhal-portal:latest"
        assert "build-evidence/<HARBOR_TAG>.json" in body, f"{name} missing build-evidence/<HARBOR_TAG>.json reference"


MUTATIONS: list[tuple[str, str, callable]] = [
    (
        "kaniko-build.sh reintroduces GITEA_AUTH -u argv credential",
        "GITEA_AUTH",
        lambda k, j, p, w, dd, de, dk: (
            k.replace('GITEA_API="${GITEA_BASE_URL}/api/v1"', 'GITEA_API="${GITEA_BASE_URL}/api/v1"\nGITEA_AUTH="-u ${GITEA_ADMIN_USER}:${GITEA_ADMIN_PASSWORD}"', 1),
            j, p, w, dd, de, dk,
        ),
    ),
    (
        "kaniko-build.sh clears EXIT cleanup trap with trap - EXIT",
        "trap - EXIT",
        lambda k, j, p, w, dd, de, dk: (
            k.replace("cleanup_all\n", "cleanup_all\ntrap - EXIT\n", 1),
            j, p, w, dd, de, dk,
        ),
    ),
    (
        "kaniko-build.sh drops --exclude='build-evidence' from rsync",
        "rsync must exclude build-evidence",
        lambda k, j, p, w, dd, de, dk: (
            k.replace(" --exclude='build-evidence'", "", 1),
            j, p, w, dd, de, dk,
        ),
    ),
    (
        "kaniko-build.sh drops monorepo-relative ./ from git show",
        "monorepo layout",
        lambda k, j, p, w, dd, de, dk: (
            k.replace('show "${BUILD_GIT_SHA}:./pnpm-lock.yaml"', 'show "${BUILD_GIT_SHA}:pnpm-lock.yaml"'),
            j, p, w, dd, de, dk,
        ),
    ),
    (
        "kaniko-build.sh skips Dockerfile FROM digest validation",
        "unpinned Dockerfile FROM",
        lambda k, j, p, w, dd, de, dk: (
            k.replace(
                'if (dn != 2 || dparts[1] == "" || index(dparts[1], "@") > 0 || length(dparts[2]) != 64 || dparts[2] !~ /^[0-9a-f]+$/ || index(ref, "$") > 0) {',
                "if (0) {",
                1,
            ),
            j, p, w, dd, de, dk,
        ),
    ),
    (
        "kaniko-build.sh skips pre-apply builder/git-helper digest validation",
        "unpinned Job builder/git-helper",
        lambda k, j, p, w, dd, de, dk: (
            k.replace(
                'if [[ ! "${BUILDER_IMAGE}" =~ @sha256:[0-9a-f]{64}$ || ! "${GIT_HELPER_IMAGE}" =~ @sha256:[0-9a-f]{64}$ ]]; then',
                "if false; then",
                1,
            ),
            j, p, w, dd, de, dk,
        ),
    ),
    (
        "kaniko-build.sh omits imageDigestRef from build-evidence",
        "imageDigestRef",
        lambda k, j, p, w, dd, de, dk: (
            k.replace("      imageDigestRef: $imageDigestRef,\n", "", 1),
            j, p, w, dd, de, dk,
        ),
    ),
    (
        "kaniko-build.sh swallows Gitea HTTP 500 error",
        "Gitea API HTTP 500",
        lambda k, j, p, w, dd, de, dk: (
            k.replace('elif [[ "${REPO_CHECK_HTTP}" == "404" ]]; then', 'elif [[ "${REPO_CHECK_HTTP}" != "200" ]]; then', 1),
            j, p, w, dd, de, dk,
        ),
    ),
    (
        "kaniko-build.sh --skip-push resolves the SHA from REPO_ROOT HEAD instead of Gitea",
        "sourceRevision mismatch",
        lambda k, j, p, w, dd, de, dk: (
            k.replace(
                "BUILD_GIT_SHA=\"$(jq -r '.commit.id // empty' \"${BRANCH_JSON}\" 2>/dev/null || true)\"",
                "BUILD_GIT_SHA=\"$(git -C \"${REPO_ROOT}\" rev-parse HEAD)\"",
                1,
            ),
            j, p, w, dd, de, dk,
        ),
    ),
    (
        "kaniko-build.sh gitea_http retries every status, not only HTTP 000",
        "must not retry non-000 HTTP 500",
        lambda k, j, p, w, dd, de, dk: (
            k.replace('[[ "${code}" != "000" ||', '[[ "${code}" == "200" ||', 1),
            j, p, w, dd, de, dk,
        ),
    ),
    (
        "kaniko-build.sh gitea_http swallows curl's non-zero exit again (|| true)",
        "truncated Gitea raw read",
        lambda k, j, p, w, dd, de, dk: (
            k.replace('2>/dev/null)" || rc=$?', '2>/dev/null)" || true', 1),
            j, p, w, dd, de, dk,
        ),
    ),
    (
        "kaniko-build.sh --skip-push hardcodes the main branch instead of default_branch",
        "default_branch head, not a hardcoded main",
        lambda k, j, p, w, dd, de, dk: (
            k.replace("branches/${GITEA_DEFAULT_BRANCH}", "branches/main", 1),
            j, p, w, dd, de, dk,
        ),
    ),
    (
        "kaniko-build.sh drops GITEA_HTTP_RETRY_SLEEP validation",
        "non-integer GITEA_HTTP_RETRY_SLEEP",
        lambda k, j, p, w, dd, de, dk: (
            k.replace('if [[ ! "${GITEA_HTTP_RETRY_SLEEP}" =~ ^[0-9]+$ ]]; then', "if false; then", 1),
            j, p, w, dd, de, dk,
        ),
    ),
    (
        "kaniko-build.sh drops the COPY --from digest gate",
        "kaniko-build.sh must reject an unpinned COPY --from image",
        lambda k, j, p, w, dd, de, dk: (
            k.replace("if (lcref in stages || lcref ~ /^[0-9]+$/) continue", "continue", 1),
            j, p, w, dd, de, dk,
        ),
    ),
    (
        "check-supply-chain-policy.mjs drops Dockerfile digest check",
        "unpinned Dockerfile FROM",
        lambda k, j, p, w, dd, de, dk: (
            k, j,
            p.replace('for (const dockerfile of ["Dockerfile", "Dockerfile.dev", "deploy/tuning-job.Dockerfile"]) {', "for (const dockerfile of []) {", 1),
            w, dd, de, dk,
        ),
    ),
    (
        "check-supply-chain-policy.mjs drops kaniko-build-job.yaml digest check",
        "unpinned kaniko-build-job.yaml image",
        lambda k, j, p, w, dd, de, dk: (
            k, j,
            p.replace(
                "    if (!DIGEST_PIN_RE.test(ref) || ref.includes(\"$\")) {\n      problems.push(`deploy/kaniko-build-job.yaml:",
                "    if (false) {\n      problems.push(`deploy/kaniko-build-job.yaml:",
                1,
            ),
            w, dd, de, dk,
        ),
    ),
    (
        "check-supply-chain-policy.mjs drops the 2.x @opentelemetry/core range",
        "vulnerable @opentelemetry/core check is wrong",
        lambda k, j, p, w, dd, de, dk: (
            k, j,
            p.replace("[2003000, 2012001], ", "", 1),
            w, dd, de, dk,
        ),
    ),
    (
        "portal-license-and-sbom.yml drops kaniko-build-job.yaml from pull_request.paths",
        "on.pull_request.paths missing portal/deploy/kaniko-build-job.yaml",
        lambda k, j, p, w, dd, de, dk: (
            k, j, p,
            w[: w.rfind('      - "portal/deploy/kaniko-build-job.yaml"\n')]
            + w[w.rfind('      - "portal/deploy/kaniko-build-job.yaml"\n') + len('      - "portal/deploy/kaniko-build-job.yaml"\n'):],
            dd, de, dk,
        ),
    ),
    (
        "developer-kaniko-builds.md reintroduces narwhal-portal:latest",
        "narwhal-portal:latest",
        lambda k, j, p, w, dd, de, dk: (
            k, j, p, w,
            dd.replace("harbor.local.narwhal.internal/library/narwhal-portal:<source-sha>", "harbor.local.narwhal.internal/library/narwhal-portal:latest", 1),
            de, dk,
        ),
    ),
]


def main() -> int:
    root = Path(__file__).resolve().parents[3]
    kaniko_src = (root / KANIKO_SCRIPT).read_text(encoding="utf-8")
    job_yaml_src = (root / KANIKO_JOB).read_text(encoding="utf-8")
    policy_src = (root / POLICY_SCRIPT).read_text(encoding="utf-8")
    workflow_src = (root / WORKFLOW).read_text(encoding="utf-8")
    doc_dev_src = (root / DOC_DEV).read_text(encoding="utf-8")
    doc_en_src = (root / DOC_README_EN).read_text(encoding="utf-8")
    doc_ko_src = (root / DOC_README_KO).read_text(encoding="utf-8")

    try:
        check_all(root, kaniko_src, job_yaml_src, policy_src, workflow_src, doc_dev_src, doc_en_src, doc_ko_src)
    except AssertionError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    if "--mutation-verify" in sys.argv:
        for label, expected_substr, fn in MUTATIONS:
            mutated = fn(kaniko_src, job_yaml_src, policy_src, workflow_src, doc_dev_src, doc_en_src, doc_ko_src)
            assert mutated != (kaniko_src, job_yaml_src, policy_src, workflow_src, doc_dev_src, doc_en_src, doc_ko_src), (
                f"mutation {label!r} was a no-op"
            )
            try:
                check_all(root, *mutated)
            except AssertionError as exc:
                if expected_substr not in str(exc):
                    print(
                        f"FAIL: mutation {label!r} failed for wrong reason: expected {expected_substr!r} in {str(exc)!r}",
                        file=sys.stderr,
                    )
                    return 1
                continue
            print(f"FAIL: mutation not rejected: {label}", file=sys.stderr)
            return 1
        print(f"PASS: R449 portal build inputs & credential-safe Kaniko path + {len(MUTATIONS)} mutations rejected")
        return 0

    print("PASS: R449 portal build inputs & credential-safe Kaniko path")
    return 0


if __name__ == "__main__":
    sys.exit(main())
