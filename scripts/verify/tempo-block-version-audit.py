#!/usr/bin/env python3
"""Read-only Tempo block-format audit (docs/runbooks/tempo-3-upgrade.md, D-vparquet2).

Tempo 2.10+ cannot read vParquet2 blocks and 3.x has no migration for them (v2 blocks were removed in
3.0, vParquet3 is read but no longer compacted since 3.1). Run this against the Tempo bucket BEFORE the
GitOps pin moves to Tempo 3.x. It lists every `<tenant>/<blockID>/meta.json` and
`meta.compacted.json`, reads the `format` field and prints one count per format.

stdin, one per line: access key, secret key, bucket (blank = tempo). Keys never go on argv. Optional env
S3_ENDPOINT, ALLOW_EMPTY=1 (a fresh install has no blocks). Needs boto3 (present in the CNPG postgres
image). Exit 0 = every block is vParquet4/vParquet5 (vParquet3 only warns), exit 1 = a vParquet2/v2/
unknown/unreadable block, nothing evaluated, a missing dependency, an S3 error or a truncated listing without
a continuation token. Writes nothing."""
import json
import os
import sys

ENDPOINT = os.environ.get("S3_ENDPOINT", "http://seaweedfs-s3.storage.svc.cluster.local:8333")
METAS = ("meta.json", "meta.compacted.json")
OK = ("vParquet4", "vParquet5")
WARN = ("vParquet3",)


def main(stdin=sys.stdin):
    try:
        import boto3
        from botocore.config import Config
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError as e:  # a missing dependency is not an S3 problem
        print(f"FAIL dependency missing: cannot import {e.name or e} (needs boto3; run it in the CNPG postgres image)")
        return 1

    ak, sk, bucket = [stdin.readline().strip() for _ in range(3)]
    bucket = bucket or "tempo"
    if not (ak and sk):
        print("FAIL usage: need access key and secret key on stdin (third line: bucket, blank = tempo)")
        return 1
    c = boto3.client("s3", endpoint_url=ENDPOINT, region_name="us-east-1", aws_access_key_id=ak,
                     aws_secret_access_key=sk, config=Config(s3={"addressing_style": "path"}))

    keys, token = [], None
    try:
        while True:
            kw = {"Bucket": bucket, **({"ContinuationToken": token} if token else {})}
            page = c.list_objects_v2(**kw)
            keys += [o["Key"] for o in page.get("Contents", [])]
            if not page.get("IsTruncated"):
                break
            token = page.get("NextContinuationToken")
            if not token:  # a partial list would hide blocks: never evaluate it
                print(f"FAIL truncated listing of bucket {bucket!r} without a continuation token after {len(keys)} key(s): "
                      "the S3 endpoint does not paginate; the audit would cover only part of the bucket")
                return 1
    except ClientError as e:
        err = e.response.get("Error", {}) if isinstance(getattr(e, "response", None), dict) else {}
        print(f"FAIL S3 rejected the listing ({err.get('Code', 'unknown code')}): check credentials, bucket name and policy")
        return 1
    except BotoCoreError as e:
        print(f"FAIL S3 endpoint unreachable or misconfigured ({type(e).__name__}) at {ENDPOINT}")
        return 1

    counts, bad = {}, []  # counts: (format, compacted) -> n ; bad: (block, why)
    for key in sorted(keys):
        parts = key.split("/")
        if len(parts) != 3 or parts[2] not in METAS:
            continue
        compacted = parts[2] == "meta.compacted.json"
        try:
            fmt = json.loads(c.get_object(Bucket=bucket, Key=key)["Body"].read()).get("format") or "missing-format"
        except Exception as e:  # unreadable or malformed meta is a finding, never a skipped block
            fmt = f"unreadable({type(e).__name__})"
        counts[(fmt, compacted)] = counts.get((fmt, compacted), 0) + 1
        if fmt not in OK + WARN:
            bad.append((f"{parts[0]}/{parts[1]}", fmt + (" compacted" if compacted else "")))

    for (fmt, compacted), n in sorted(counts.items()):
        print(f"format {fmt}{' (compacted, pending delete)' if compacted else ''}: {n}")
    total = sum(counts.values())
    for fmt in WARN:
        n = sum(v for (f, _), v in counts.items() if f == fmt)
        if n:
            print(f"WARN {n} {fmt} block(s): Tempo 3.x reads them but 3.1 no longer compacts them; they expire with block_retention")
    for block, why in bad[:50]:
        print(f"FAIL {block} {why}")
    if len(bad) > 50:
        print(f"FAIL ... and {len(bad) - 50} more")
    if bad:
        print(f"FAIL {len(bad)} of {total} block(s) cannot be read by Tempo 3.x: let them expire (block_retention, "
              "chart default 24h; compacted ones after compacted_block_retention) or accept losing them, then re-run")
        return 1
    if not total and os.environ.get("ALLOW_EMPTY") != "1":
        print(f"FAIL no blocks evaluated in bucket {bucket!r}: wrong bucket or credentials? (ALLOW_EMPTY=1 for a fresh install)")
        return 1
    print(f"PASS {total} block(s) evaluated, none unreadable by Tempo 3.x")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # anything else must read as FAIL, not as a bare traceback
        print(f"FAIL unexpected error ({type(e).__name__}): {e}")
        sys.exit(1)
