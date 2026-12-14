#!/usr/bin/env python3
"""R490: scripts/verify/tempo-block-version-audit.py against a stubbed boto3 (run from the repo root; D-vparquet2).

The audit is the pre-upgrade guard for Tempo 3.x (2.10+ cannot read vParquet2, 3.x has no migration).
Proves: a vParquet2/v2/format-less/unreadable block, live or compacted, on any list page, is exit 1 with
the block named; vParquet4/5 pass; vParquet3 warns but passes; an empty bucket is exit 1 unless
ALLOW_EMPTY=1; non-meta objects are ignored; an import error, a ClientError, a BotoCoreError and any other exception each get their own accurate FAIL line (never a traceback); a truncated listing without a continuation token fails; the keys are
read from stdin, never argv. --mutation-verify rejects 11 weakened copies of the script."""
import io
import json
import os
import runpy
import sys
import tempfile
import types

SCRIPT = "scripts/verify/tempo-block-version-audit.py"
T = "single-tenant"
STUB_ERRORS = {}


def meta(block, fmt, compacted=False):
    body = {"blockID": block} if fmt is None else {"format": fmt, "blockID": block}
    return (f"{T}/{block}/meta.compacted.json" if compacted else f"{T}/{block}/meta.json",
            json.dumps(body).encode() if fmt != "<garbage>" else b"{not json")


def install(objects, page_size=1000, fail=None, token_drop=False, no_boto3=False):
    """Stub boto3 over `objects` (key -> bytes), paginating `page_size` keys per list call."""
    boto3 = types.ModuleType("boto3")
    cfg = types.ModuleType("botocore.config")
    cfg.Config = lambda **kw: None
    botocore = types.ModuleType("botocore")
    exc = types.ModuleType("botocore.exceptions")

    class BotoCoreError(Exception):
        pass

    class EndpointConnectionError(BotoCoreError):
        pass

    class ClientError(Exception):
        def __init__(self, code):
            super().__init__(code)
            self.response = {"Error": {"Code": code}}

    exc.BotoCoreError, exc.ClientError = BotoCoreError, ClientError
    STUB_ERRORS.update(client=ClientError, core=EndpointConnectionError)

    class Client:
        def list_objects_v2(self, Bucket, ContinuationToken=None, **kw):
            if fail == "client":
                raise ClientError("AccessDenied")
            if fail == "core":
                raise EndpointConnectionError()
            if fail:
                raise RuntimeError(fail)
            keys = sorted(objects)
            start = int(ContinuationToken or 0)
            chunk = keys[start:start + page_size]
            more = start + page_size < len(keys)
            return {"Contents": [{"Key": k} for k in chunk], "IsTruncated": more,
                    **({"NextContinuationToken": str(start + page_size)} if more and not token_drop else {})}

        def get_object(self, Bucket, Key):
            return {"Body": io.BytesIO(objects[Key])}

    boto3.client = lambda *a, **kw: Client()
    sys.modules.update({"boto3": boto3, "botocore": botocore, "botocore.config": cfg, "botocore.exceptions": exc})
    if no_boto3:
        sys.modules["boto3"] = None  # `import boto3` raises ImportError


def run(src, objects, env=None, **kw):
    install(objects, **kw)
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
        f.write(src)
    old_in, old_out, old_env = sys.stdin, sys.stdout, dict(os.environ)
    sys.stdin, sys.stdout = io.StringIO("AK\nSK\n\n"), io.StringIO()
    os.environ.update(env or {})
    rc = 0
    try:
        runpy.run_path(f.name, run_name="__main__")
    except SystemExit as e:
        rc = e.code
    finally:
        out = sys.stdout.getvalue()
        sys.stdin, sys.stdout = old_in, old_out
        os.environ.clear(); os.environ.update(old_env)
        os.unlink(f.name)
    return rc, out


def cases(src):
    ok = dict([meta("a1", "vParquet4"), meta("a2", "vParquet5"), meta("a3", "vParquet4", True),
               (f"{T}/a1/data.parquet", b"x"), (f"{T}/index.json.gz", b"x"), ("other-tenant/loose.json", b"x")])
    rc, out = run(src, ok)
    assert rc == 0 and "PASS 3 block(s)" in out and "FAIL" not in out and "WARN" not in out, out
    assert "format vParquet4: 1" in out and "format vParquet4 (compacted, pending delete): 1" in out, out

    rc, out = run(src, {**ok, **dict([meta("b2", "vParquet2")])})
    assert rc == 1 and f"FAIL {T}/b2 vParquet2" in out and "PASS" not in out, out
    rc, out = run(src, {**ok, **dict([meta("b3", "vParquet2", True)])})
    assert rc == 1 and f"FAIL {T}/b3 vParquet2 compacted" in out, out
    rc, out = run(src, {**ok, **dict([meta("b4", "v2")])})
    assert rc == 1 and f"FAIL {T}/b4 v2" in out, out
    rc, out = run(src, {**ok, **dict([meta("b5", None)])})
    assert rc == 1 and "missing-format" in out, out
    rc, out = run(src, {**ok, **dict([meta("b6", "<garbage>")])})
    assert rc == 1 and "unreadable" in out and "Traceback" not in out, out  # an unreadable meta is a finding
    rc, out = run(src, {**ok, **dict([meta("zz", "vParquet2")])}, page_size=2)
    assert rc == 1 and f"FAIL {T}/zz vParquet2" in out, out  # the bad block sits on the last list page

    rc, out = run(src, {**ok, **dict([meta("c3", "vParquet3")])})
    assert rc == 0 and "WARN 1 vParquet3" in out and "PASS 4 block(s)" in out, out

    rc, out = run(src, {})
    assert rc == 1 and "no blocks evaluated" in out and "PASS" not in out, out  # evaluated nothing is not a pass
    rc, out = run(src, {}, env={"ALLOW_EMPTY": "1"})
    assert rc == 0 and "PASS 0 block(s)" in out, out
    rc, out = run(src, {f"{T}/a1/data.parquet": b"x"})
    assert rc == 1, out  # objects but no meta is still nothing evaluated

    rc, out = run(src, ok, fail="client")
    assert rc == 1 and "FAIL S3 rejected the listing (AccessDenied)" in out and "Traceback" not in out, out
    rc, out = run(src, ok, fail="core")
    assert rc == 1 and "FAIL S3 endpoint unreachable or misconfigured (EndpointConnectionError)" in out, out
    rc, out = run(src, ok, fail="boom")
    assert rc == 1 and "FAIL unexpected error (RuntimeError): boom" in out and "S3" not in out and "Traceback" not in out, out
    rc, out = run(src, ok, no_boto3=True)
    assert rc == 1 and "FAIL dependency missing: cannot import boto3" in out and "S3" not in out, out
    rc, out = run(src, ok, page_size=4, token_drop=True)  # truncated, no continuation token: partial list must fail
    assert rc == 1 and "FAIL truncated listing" in out and "PASS" not in out, out
    assert "sys.argv" not in src and "environ[" not in src, "credentials must come from stdin only"


MUTATIONS = [
    ("vParquet2 treated as readable", 'OK = ("vParquet4", "vParquet5")', 'OK = ("vParquet2", "vParquet4", "vParquet5")'),
    ("bad blocks no longer collected", "if fmt not in OK + WARN:", "if False:"),
    ("vParquet3 hard-fails", "WARN = (\"vParquet3\",)", "WARN = ()"),
    ("compacted metas skipped", 'METAS = ("meta.json", "meta.compacted.json")', 'METAS = ("meta.json",)'),
    ("pagination ignored", 'if not page.get("IsTruncated"):', "if True:"),
    ("findings exit 0", "if bad:\n        print(f\"FAIL {len(bad)} of", "if bad and False:\n        print(f\"FAIL {len(bad)} of"),
    ("empty bucket passes", "if not total and os.environ.get", "if False and os.environ.get"),
    ("truncated listing accepted", "                return 1\n    except ClientError", "                break\n    except ClientError"),
    ("import error reported as S3", "FAIL dependency missing:", "FAIL S3 request error:"),
    ("ClientError message lost", "FAIL S3 rejected the listing", "FAIL unexpected error"),
    ("unreadable meta read as OK", 'fmt = f"unreadable({type(e).__name__})"', 'fmt = "vParquet4"'),
]


def main():
    src = open(SCRIPT, encoding="utf-8").read()
    cases(src)
    if "--mutation-verify" in sys.argv:
        for name, old, new in MUTATIONS:
            assert src.count(old) == 1, f"mutation anchor missing or ambiguous: {name}"
            try:
                cases(src.replace(old, new))
            except AssertionError:
                continue
            raise SystemExit(f"FAIL: mutation not rejected: {name}")
        print(f"PASS: R490 tempo block audit behaviour ({len(MUTATIONS)} mutations rejected)")
    else:
        print("PASS: R490 tempo block audit behaviour")


if __name__ == "__main__":
    main()
