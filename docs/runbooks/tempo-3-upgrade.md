# Runbook: Tempo 2.9 -> 3.1 (chart 2.2.3 -> 3.2.2) live upgrade and the vParquet2 audit

Applies to `monitoring/tempo` (`gitops/charts/narwhal-apps/templates/tempo.yaml`). Decision D-vparquet2:
the old pin "2.9.0 pending a live vParquet2 block audit" is lifted (owner, 2026-12-13); this runbook is
the audit and the rollout. Sources read: Tempo 2.10, 3.0 and 3.1 release notes, the "Upgrade" and
"Migrate from Tempo 2.x to 3.0" pages (grafana.com/docs/tempo/latest, 2026-12-14) and the chart 3.2.2 README.

## What is irreversible

- Tempo 2.10+ cannot read vParquet2 blocks; 3.0 removed the v2 block encoding; 3.1 reads vParquet3 but no longer
  compacts it. Upstream has no conversion path: the 2.10 notes say to let old blocks expire before upgrading.
- 3.1 writes vParquet5 by default. Tempo 2.9 cannot read it, and there is no supported 3.x -> 2.x downgrade.
- 3.x does not replay a 2.x ingester WAL. Traces still in memory/WAL at the switch are lost (upstream default
  windows: up to ~45 min). Retention is 24h (chart default `tempo.retention`, unchanged), so the data at stake is
  at most one day of traces.

## 1. Audit (read-only, before anything is pushed)

`scripts/verify/tempo-block-version-audit.py` lists `<tenant>/<blockID>/meta.json` and `meta.compacted.json` in
the `tempo` bucket and counts the `format` field. Keys go over stdin, never argv (same pattern as
`docs/runbooks/seaweedfs-s3-auth.md`, boto3 is in the CNPG postgres image). Do not print the Secret.

```bash
get() { kubectl -n "$1" get secret "$2" -o jsonpath="{.data.$3}" | base64 -d; echo; }
{ get monitoring tempo-s3-credentials S3_ACCESS_KEY_ID; get monitoring tempo-s3-credentials S3_SECRET_ACCESS_KEY; echo tempo; } \
  | kubectl -n database exec -i narwhal-db-1 -c postgres -- python3 -c "$(cat scripts/verify/tempo-block-version-audit.py)"
echo "audit rc=$?"
```

Expected on a cluster that never set `storage.trace.block.version` (this repo never does): only `vParquet4`
lines and `PASS`. Cheap cross-check from the running 2.9 compactor (not a substitute): in the 72 h before this
runbook was written the local cluster logged 144 `compacting block` events, all `version=vParquet4`:

```bash
kubectl -n monitoring logs tempo-0 --since=72h | grep -o 'msg="compacting block" version=[A-Za-z0-9]*' | sort | uniq -c
```

| Audit result | Action |
|---|---|
| rc 0, only vParquet4/5 | go to step 2 |
| `WARN` vParquet3 | go on; they stay readable and expire with retention |
| `FAIL ... vParquet2`, `v2`, `missing-format`, `unreadable` | **wait**: live blocks expire after `block_retention` (24h), compacted ones after `compacted_block_retention` (1h default); re-run until rc 0. Or **accept the loss** (traces are 24h data): only with the owner's OK, then delete those block prefixes from the bucket and re-run |
| `FAIL no blocks evaluated` | wrong bucket or credentials; on a fresh install set `ALLOW_EMPTY=1` |

Rewriting vParquet2 blocks is not offered: the upstream pages read name no conversion tool, and a compaction
only touches recent blocks.

## 2. Roll out (GitOps: Gitea chart registry + narwhal-apps template)

1. Mirror on air-gapped/Kakao clusters first (`narwhal-version-upgrade` step 5): `docker.io/grafana/tempo:3.1.2`
   (`sha256:9864b014...a731`), then `MIRROR=... python3 scripts/test/check-mirror-pins.py`.
2. Optional, to keep the last minutes: port-forward `tempo-0` :3200 and `POST /shutdown` (2.9 flushes traces and
   WAL to the backend and exits; the pod restarts as 2.9 for seconds). Skip it if losing ~45 min is acceptable.
3. Publish the chart: `scripts/gitops/publish-chart-to-gitea.sh --fetch https://grafana-community.github.io/helm-charts tempo 3.2.2`.
4. `ARGOCD_APP=tempo scripts/gitops/push-to-gitea.sh "chore(tempo): 3.1.2 (chart 3.2.2)" charts/narwhal-apps/templates/tempo.yaml`.
   Argo rolls `StatefulSet/tempo` (same `serviceName: tempo-headless`, same `storage` claim) and creates the new
   `Service/tempo-headless`.

## 3. Verify

```bash
kubectl -n monitoring rollout status sts/tempo --timeout=600s
kubectl -n monitoring get pod tempo-0 -o jsonpath='{.spec.containers[0].image}{" "}{.status.containerStatuses[0].restartCount}{"\n"}'  # 3.1.2, 0
kubectl -n monitoring logs tempo-0 | grep -i -E 'level=(error|warn)' | head      # no config / vParquet errors
kubectl -n monitoring port-forward pod/tempo-0 3200 & sleep 2
curl -sf localhost:3200/ready; curl -s localhost:3200/status/version
curl -s 'localhost:3200/api/search?limit=5' | head -c 400                          # recent traces, minutes after rollout
```

- Old traces still readable: `curl -s localhost:3200/api/traces/<id of a pre-upgrade trace>` (pick one from step 1 time).
- Grafana datasource `tempo` (`http://tempo:3200`, unchanged) Explore returns traces; Tempo -> Loki links still work.
- Ingest: `kubectl -n monitoring logs ds/k8s-monitoring-alloy-logs | grep -i tempo` shows no export errors, and
  `tempo_distributor_spans_received_total` rises (Prometheus). `tempo-ingress-policy` is unchanged and allows
  only 4317/3200 + HBONE 15008, so a new peer port would show up as a denied flow here first.
- Watch `tempo-0` restartCount and `kubectl -n monitoring top pod tempo-0` for a day: 3.x monolithic memory
  against the 1536Mi limit is not measured (the 2.x ballast / compactor cause of #420 is gone).
- Liveness and readiness both hit `/ready` (initial delay 30s/20s, 3 failures). The 3.x monolithic
  live-store readiness wait was not measured; if the pod is restarted before Ready, raise
  `tempo.livenessProbe.initialDelaySeconds` before anything else.

## 4. Rollback

Roll forward is the default. To go back to 2.9: revert `tempo.yaml` (chart 2.2.3, `tag: 2.9.0`, `memBallastSizeMbs: 0`)
and push it, then delete the objects whose `format` is `vParquet5` (2.9 cannot read them; the audit prints the
counts) and clear the 3.x WAL by deleting `pod/tempo-0` together with `pvc/storage-tempo-0` (S3 is untouched; only
the WAL and local blocks on the claim go). Anything written by 3.x since the switch is lost.
