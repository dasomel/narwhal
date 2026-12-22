# Runbook: rotate the harbor, gitea or keycloak database password (#1129)

Status: not yet trialled end to end with the three applications. The database behaviour in section 1 was measured on a
throwaway CloudNativePG cluster (operand 18.7, one instance plus a PgBouncer pooler). What Harbor, Gitea and Keycloak
do on a changed password is read from their charts and the operator source. Run it only with the cluster owner's
approval (`AGENTS.md` Boundaries), one application at a time, and finish each one before the next.

## 1. What happens during a rotation

The source of truth is `database/narwhal-db-credentials` (keys `harbor-password`, `gitea-password`,
`keycloak-password`). Each application holds its own copy:

| Application | Copy it reads | Picks up a new value | Argo CD |
|---|---|---|---|
| Harbor (`harbor-core` only) | `devtools/harbor-db-credentials` | at container start, restart needed | owns Harbor, not this Secret |
| Gitea | PVC `app.ini`, merged from the chart's inline-config Secret | `12-gitea.sh`: the chart's `checksum/config` changes, so the pod restarts (`Recreate`) | does not own Gitea |
| Keycloak | `iam/keycloak-db-secret` | operator 26.8.3 hashes the Secret into the pod template and restarts the pod | owns the Keycloak CR, not this Secret |

Measured on the throwaway database, directly on `narwhal-db-rw` and through `narwhal-db-pooler-rw`:

- Sessions that are already open keep working after the role password changes.
- New logins with the old password fail at once; new logins with the new password work at once.
- The pooler needs no restart or reload. The three applications connect to `narwhal-db-rw`, not to the pooler.

So from step 3 until the application restarts, it keeps serving on open connections and fails only when its pool opens
a new one. That can be minutes later, or not until its next restart. A working UI is not evidence; run the checks.

## 2. What is interrupted

Durations have not been measured for any application.

| Application | Interruption |
|---|---|
| Harbor | `harbor-core` rolling update. API, login and push/pull authorization depend on it. With the chart's rolling update the old pod should stay until the new one is Ready |
| Gitea | Down from the old pod stopping until the new one is Ready (`Recreate`, one replica). Argo CD cannot fetch charts meanwhile |
| Keycloak | Single instance: SSO and new logins are down while the pod restarts |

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
pods_env_is iam app=keycloak keycloak KC_DB_PASSWORD "${new}" && echo "keycloak has the new password"
```

The operator may take a little while to start the rollout, so repeat the last two commands if the check fails at once.
If it still fails after 5 minutes: `kubectl delete pod -n iam keycloak-0`, then repeat them. Then log in through SSO.

### Gitea

Gitea has no safe hand edit (the password sits inside a multi-line chart Secret), so run its script. It needs the
bundled charts in `/home/vagrant/charts`. It checks the login first, upgrades the release, and fails unless the
running pod's `app.ini` has the new value.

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
- Until [#1128](https://github.com/dasomel/narwhal/issues/1128) is merged, `07-cnpg.sh` on an installed cluster must be
  followed by `14-gitops-bootstrap.sh`, which restores the GitOps form of the database cluster.
- `08-5-registry.sh` and `11-keycloak.sh` apply their bootstrap form of Harbor and Keycloak, which Argo CD then
  reverts, with further restarts.
- `08-5-registry.sh` is not a critical script: in a Phase 2 run its failure is only a `WARN` line. Read the output for
  `ERROR:` or run it on its own.

Not covered here: the `narwhal` owner password (key `password`) and the S3, admin and OIDC credentials.
