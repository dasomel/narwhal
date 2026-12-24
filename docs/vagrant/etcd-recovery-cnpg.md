# etcd 복구 중 CNPG primary 확인: DB가 답하지 않을 때

[재해 복구 4절](disaster-recovery.md#4-etcd-클러스터-복구)의 시나리오 3의 4)단계에서만 연다(시나리오 2에서
넘어온 경우 포함). `etcd`는 복원해 시작했고 API
서버는 **아직 올리지 않은** 상태다. 4절의 [CNPG 상태]로 `currentPrimary`, `targetPrimary`, `instances`를 읽어 둔다.

| 블록 | 어디서 | 필요한 것 |
|---|---|---|
| [CNPG 디스크] | master-1의 root 셸 | 없음 |
| [CNPG 제어 파일] | DB image가 있는 워커의 root 셸(single이면 master-1) | 없음 |
| [CNPG 최후 수단] | master-1의 root 셸 | 4절의 [설정]을 실행한 셸(`now`, `have_space`를 쓴다) |

끝나면 [4절](disaster-recovery.md#4-etcd-클러스터-복구)의 [API 시작] 블록으로 돌아간다. [CNPG 디스크]와
[CNPG 제어 파일]은 kind 노드 컨테이너에서 시험했고, [CNPG 최후 수단]은 시험하지 않았다. 실제 CNPG operator로는 시험하지
않았다.

**어느 노드에서도 DB가 돌지 않으면**(전체 재부팅 뒤에는 API 없이 시작하지 않는다) 디스크와 비교한다. 데이터는
master-1의 NFS `/srv/nfs/k8s/database/<인스턴스>/pgdata`에 있다.

```bash
# [CNPG 디스크] master-1에서. standby.signal이 없는 쪽이 primary였다. TLI는 가장 새 WAL 파일의 timeline
for d in /srv/nfs/k8s/database/narwhal-db-*/pgdata; do
  [ -f "$d/global/pg_control" ] || continue
  role=primary
  [ ! -f "$d/standby.signal" ] || role=standby
  inst=${d%/pgdata}
  echo "${inst##*/} role=$role wal=$(ls "$d/pg_wal" | grep -E '^[0-9A-F]{24}$' | sort | tail -n 1)"
done
```

```bash
# [CNPG 제어 파일] DB image가 있는 워커에서(single이면 master-1). INST= 뒤에 인스턴스 이름. 인스턴스마다 실행
INST=
PGIMG=$(ctr -n k8s.io images ls -q | grep '/cloudnative-pg/postgresql[@:]' | head -n 1)
mkdir -p /mnt/pgcheck && mount -t nfs -o ro,nolock,vers=3 192.168.56.10:/srv/nfs/k8s/database /mnt/pgcheck \
  && ctr -n k8s.io run --rm --mount "type=bind,src=/mnt/pgcheck/${INST:?}/pgdata,dst=/pgdata,options=rbind:ro" \
       "${PGIMG:?}" "pgcheck-$$" pg_controldata /pgdata | grep -E 'cluster state|TimeLineID|checkpoint location'
umount /mnt/pgcheck
```

`role=primary`가 정확히 하나이고 `currentPrimary`·`targetPrimary`와 같으며, 그 인스턴스의 `cluster state`에 `recovery`가
없고 `TimeLineID`가 다른 인스턴스보다 작지 않으면 `CNPG_OK=yes`다.

**최후 수단 (둘 다 맞출 수 없을 때).** 데이터베이스 하나 때문에 클러스터를 계속 내려 둘 수 없으면, DB 디렉터리를 먼저
복사하고 진행한다. **위험:** instance manager가 복원한 status를 따라 뒤처진 인스턴스를 승격할 수 있고, snapshot 뒤의
쓰기는 `pg_rewind`로 버려질 수 있다. 그 데이터는 복사본에만 남으며 되살리는 것은 수작업이다([5절](disaster-recovery.md#5-데이터베이스-cnpg-복구)).
복사 전에 nfs-quota-agent의 자동 정리(`cleanup-dry-run=false`)를 켰다면 끄고, 웹 UI에서 고아 디렉터리를 삭제하지
않는다(복사본은 PV가 없는 디렉터리다).
먼저 워커를 모두 `vagrant halt`하고(single이면 [CNPG 실제]에 답하는 DB가 없을 때만), [controller 0] 뒤에 켠다. 워커가
꺼져 있어 webhook이 `scale`을 막으면 워커를 켜고 바로 [controller 0]을 다시 실행한다.

```bash
# [CNPG 최후 수단] master-1에서. DB가 어디서도 돌지 않을 때만
COPY=/srv/nfs/k8s/cnpg-before-$(now)
have_space /srv/nfs/k8s/database /srv/nfs/k8s 1 && [ ! -e "$COPY" ] && cp -a /srv/nfs/k8s/database "$COPY" \
  && echo "복사 완료: $COPY. 이제 [API 시작]에서 CNPG_OK=yes"
```
