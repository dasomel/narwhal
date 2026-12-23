# CNPG 이전 아카이브 정리 (#1130)

`s3://cnpg-backup` 안의 prefix는 다음과 같습니다.

| prefix | 내용 |
|--------|------|
| `narwhal-db/<serverName>/{base,wals}` | 해당 `serverName`의 아카이브. 라이브 Cluster의 값(기본 `narwhal-db`)만 현재 쓰는 것 |
| `narwhal-db/{base,wals}` | #1128 이전 `07-cnpg.sh`(`destinationPath: s3://cnpg-backup/`)가 쓴 것 |

> **`narwhal-db/` 전체를 지우지 마세요.** 라이브 아카이브가 그 **안에** 있습니다. 이전 아카이브는 그
> 시점으로 되돌릴 수 있는 유일한 백업일 수 있습니다. 삭제는 되돌릴 수 없고, 운영자가 직접 확인하고
> 수행합니다.

1. 모든 Cluster의 쓰기 위치와 복구 원본을 확인합니다. 후보 prefix가 여기에 나오면 지우지 않습니다.
   `destinationPath`가 `s3://cnpg-backup/`이면 `narwhal-db/{base,wals}`가 **라이브**입니다.

    ```bash
    kubectl get cluster.postgresql.cnpg.io -A -o jsonpath='{range .items[*]}{.metadata.name}{" dest="}{.spec.backup.barmanObjectStore.destinationPath}{" serverName="}{.spec.backup.barmanObjectStore.serverName}{" recoveringFrom="}{.spec.externalClusters[*].barmanObjectStore.serverName}{"\n"}{end}'
    ```

2. prefix별 객체 수와 마지막 기록 시각을 봅니다.

    ```bash
    PRIMARY=$(kubectl -n database get cluster narwhal-db -o jsonpath='{.status.currentPrimary}')
    for k in ACCESS_KEY_ID ACCESS_SECRET_KEY; do
      kubectl -n database get secret cnpg-s3-credentials -o jsonpath="{.data.$k}" | base64 -d; echo
    done | kubectl -n database exec -i "$PRIMARY" -c postgres -- python3 -c '
    import boto3, sys
    ak, sk = sys.stdin.read().split()
    s3 = boto3.client("s3", endpoint_url="http://seaweedfs-s3.storage.svc.cluster.local:8333",
                      aws_access_key_id=ak, aws_secret_access_key=sk, region_name="us-east-1")
    seen = {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket="cnpg-backup"):
        for o in page.get("Contents", []):
            parts = o["Key"].split("/")
            cut = next((i for i, p in enumerate(parts) if p in ("base", "wals")), len(parts) - 1)
            seen.setdefault("/".join(parts[:cut + 1]), []).append((o["LastModified"], o["Size"]))
    for prefix, objs in sorted(seen.items()):
        print(f"{prefix:48} objects={len(objs):4} bytes={sum(s for _, s in objs):10} newest={max(m for m, _ in objs):%F %T}Z")
    '
    ```

3. [재해복구 런북 시나리오 3](../vagrant/disaster-recovery.md#시나리오-3-전체-클러스터-장애)의 Step 1, 3, 4를 실행해 **라이브 아카이브가 실제로 복원되는지** 확인합니다. 앱은 멈추지 않아도
   되며, 그때는 앱별 시각이 달라 `중단`이 나와도 두 출력의 `marker`가 같으면 됩니다. 그 뒤 2번을 다시
   실행합니다. 라이브 `wals`의 `newest`만 새로워져야 합니다. **어느 prefix도 새로워지지 않으면 아카이빙이
   고장 난 것이니 아무것도 지우지 마세요.**
4. 후보가 더 필요 없다고 판단한 경우에만 **해당 prefix를 정확히 지정해** 지웁니다(되돌릴 수 없음). 아래는
   #1128 이전 `base`/`wals`를 지우는 명령이며, 같은 셸에서 3번의 복원이 증명되지 않았거나 다른 Cluster가
   `s3://cnpg-backup/`을 쓰면 지우지 않습니다.

    ```bash
    if ! ALL=$(kubectl get cluster.postgresql.cnpg.io -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{" "}{.spec.backup.barmanObjectStore.destinationPath}{" "}{.spec.externalClusters[*].barmanObjectStore.destinationPath}{"\n"}{end}'); then
      echo "중단: Cluster 목록을 조회하지 못해 아무것도 지우지 않았습니다."
    elif OTHER=$(grep -v '^database/narwhal-db ' <<< "$ALL" | grep -E ' s3://cnpg-backup(/| |$)'); then
      echo "중단: 다른 Cluster가 s3://cnpg-backup/을 씁니다. 지우지 않았습니다. $OTHER"
    elif [ "$WAL_OK" = yes ] && [ -n "$MARK" ] && [[ "$RESTORED" == *"$MARK"* ]] && [ "$LIVE" = "s3://cnpg-backup/narwhal-db/$OLD" ]; then
      kubectl exec -n storage seaweedfs-filer-0 -- sh -c "echo 'fs.rm -r /buckets/cnpg-backup/narwhal-db/wals /buckets/cnpg-backup/narwhal-db/base' | weed shell"
    else
      echo "중단: 라이브 아카이브의 복원이 증명되지 않아 아무것도 지우지 않았습니다."
    fi
    ```
