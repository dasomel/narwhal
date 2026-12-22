# Runbook: rotate the harbor, gitea or keycloak database password (#1129)

Status: trialled 2026-12-23 on a throwaway single-node k3s cluster (CloudNativePG 18.7 with one instance and a
PgBouncer pooler, Harbor chart 1.20.0, Gitea chart 12.7.0, Keycloak operator 26.8.3). Not trialled on a Narwhal
cluster: no Argo CD, ingress, ambient mesh, NetworkPolicy or second database instance. Run it only with the cluster
owner's approval (`AGENTS.md` Boundaries), one application at a time, and finish each one before the next.

## 1. What happens during a rotation

The source of truth is `database/narwhal-db-credentials` (keys `harbor-password`, `gitea-password`,
`keycloak-password`). Each application holds its own copy:

| Application | Copy it reads | Picks up a new value | Argo CD |
|---|---|---|---|
| Harbor (`harbor-core` only) | `devtools/harbor-db-credentials` | at container start, restart needed | owns Harbor, not this Secret |
| Gitea | PVC `app.ini`, merged from the chart's inline-config Secret | `12-gitea.sh`: the chart's `checksum/config` changes, so the pod restarts (`Recreate`) | does not own Gitea |
| Keycloak | `iam/keycloak-db-secret` | operator 26.8.3 hashes the Secret into the pod template and restarts the pod | owns the Keycloak CR, not this Secret |

Measured on the database, directly on `narwhal-db-rw` and through `narwhal-db-pooler-rw`:

- Sessions that are already open keep working after the role password changes.
- New logins with the old password fail at once; new logins with the new password work at once.
- The pooler needs no restart or reload. The three applications connect to `narwhal-db-rw`, not to the pooler.

So from step 3 until the application restarts, it keeps serving on open connections and fails only when its pool opens
a new one. That can be minutes later, or not until its next restart. A working UI is not evidence; run the checks.

## 2. What is interrupted

Measured on the throwaway cluster with one probe a second (an authenticated read and a write), images already pulled.
Expect longer on a loaded cluster.

| Application | Interruption seen | Script run time |
|---|---|---|
| Harbor | `harbor-core` rolling update: at most one failed probe (about 1 s) per rotation, five rotations | `08-5-registry.sh` 12 to 44 s |
| Gitea | About 7 s with no answer (`Recreate`, one replica), three rotations. Argo CD cannot fetch charts meanwhile | `12-gitea.sh` about 30 s |
| Keycloak | Single instance: SSO down 9 to 24 s. The operator starts the restart 40 to 70 s after the Secret changes | `11-keycloak.sh` 79 to 89 s |

## 3. Prepare

Run on `master-1` (`vagrant ssh master-1`, then `sudo -u vagrant bash`). On a Kakao cluster use the same script paths
on the first control-plane node. `lib.sh` turns on `set -euo pipefail`, so a failing command ends this shell.

```bash
export KUBECONFIG=/home/vagrant/.kube/config-local
source /home/vagrant/scripts/common/lib.sh
APP=harbor   # harbor, gitea or keycloak
primary=$(kubectl get pod -n database -l cnpg.io/cluster=narwhal-db,role=primary -o jsonpath='{.items[0].metadata.name}')
old=$(read_secret_field narwhal-db-credentials database "${APP}-password")
db_login_ok "${APP}" "${APP}" "${old}" && echo "current password works"
(umask 077; printf '%s\n' "${old}" > "/dev/shm/db-rotate-${APP}.old")
```

Stop here if the current password does not work: fix that first (section 7).

## 4. Change the password

Use `generate_password` (letters and digits only). `12-gitea.sh` passes the value through `helm --set`, which treats
characters such as `,` and `{` as syntax.

```bash
# 1. New value, never typed and never on a command line
new=$(generate_password)
# 2. Source of truth first: if you stop here, the role still has the old password and nothing is broken
secret_patch database narwhal-db-credentials "${APP}-password=${new}"
# 3. The role. psql sends only a SCRAM verifier to the server, so the server log gets no password
printf '%s\n%s\n' "${new}" "${new}" |
  kubectl exec -i -n database "${primary}" -c postgres -- psql -U postgres -v ON_ERROR_STOP=1 -c "\\password ${APP}"
db_login_ok "${APP}" "${APP}" "${new}" && echo "role accepts the new password"
```

Then do the matching step in section 5 straight away.

## 5. Hand it to the application and verify

This is the short path: it does not re-run Phase 2.

### Harbor

```bash
secret_patch devtools harbor-db-credentials "password=${new}"
kubectl rollout restart deployment/harbor-core -n devtools
kubectl rollout status deployment/harbor-core -n devtools --timeout=600s
pods_env_is devtools app=harbor,component=core core POSTGRESQL_PASSWORD "${new}" && echo "harbor-core has the new password"
```

Then log in to the Harbor UI and open a project (both read the database).

### Keycloak

```bash
secret_patch iam keycloak-db-secret "password=${new}"
kubectl rollout status statefulset/keycloak -n iam --timeout=600s
for i in $(seq 1 30); do pods_env_is iam app=keycloak keycloak KC_DB_PASSWORD "${new}" && break; sleep 10; done
kubectl rollout status statefulset/keycloak -n iam --timeout=600s
pods_env_is iam app=keycloak keycloak KC_DB_PASSWORD "${new}" && echo "keycloak has the new password"
```

The operator takes up to about a minute to start, so the loop waits for it. If the last line prints nothing:
`kubectl delete pod -n iam keycloak-0`, then run the last three lines again. Then log in through SSO.

### Gitea

Gitea has no safe hand edit (the password sits inside a multi-line chart Secret), so run its script. It needs the
bundled charts in `/home/vagrant/charts`. It checks the login first, upgrades the release, and fails unless the
running Gitea can log in to its database (`gitea admin auth list`).

```bash
bash /home/vagrant/scripts/cluster/12-gitea.sh
```

Then open a repository in the UI and check that Argo CD applications are still `Synced`.

When all checks pass: `rm "/dev/shm/db-rotate-${APP}.old"`.

## 6. Roll back

Put the old value back the same way: `new=$(cat "/dev/shm/db-rotate-${APP}.old")`, then repeat section 4 from step 2
and the application's part of section 5.

## 7. If it stops half way

| State | How it looks | What to do |
|---|---|---|
| Source Secret changed, role not | `db_login_ok` fails with the new value, the app still works | Run section 4 step 3 with the value from `read_secret_field` |
| Role changed, application not | App works on open connections, `pods_env_is` fails | Run the application's part of section 5 |
| Application Secret changed, not restarted | `pods_env_is` fails | Restart it (section 5) |
| Source and role disagree and you do not know which is right | `db_login_ok` fails | Run section 4 again from step 1: it sets both to a fresh value |

A new shell loses `new`: read it back with `new=$(read_secret_field narwhal-db-credentials database "${APP}-password")`.

## 8. Using Phase 2 instead

A Phase 2 re-run also converges: `07-cnpg.sh` sets the three role passwords from `narwhal-db-credentials`, then
`08-5-registry.sh`, `11-keycloak.sh` and `12-gitea.sh` sync, restart and verify. Each of the three refuses a password
the role does not accept and leaves the application's copy unchanged. Differences from the short path:

- All three applications are off their password at the same time, for much longer.
- `08-5-registry.sh` and `11-keycloak.sh` apply their bootstrap form of Harbor and Keycloak, which Argo CD then
  reverts, with further restarts.
- `08-5-registry.sh` restarts `harbor-core` on every run, changed password or not, because `helm upgrade` renders a
  new `checksum/secret`.
- `08-5-registry.sh` is not a critical script: in a Phase 2 run its failure is only a `WARN` line. Read the output for
  `ERROR:` or run it on its own.

Not covered here: the `narwhal` owner password (key `password`) and the S3, admin and OIDC credentials.
