# Runbook: rotate the harbor, gitea or keycloak database password (#1129)

Status: trialled 2026-12-23 on a throwaway single-node k3s cluster (CloudNativePG 18.7 with one instance and a
PgBouncer pooler, Harbor chart 1.20.0, Gitea chart 12.7.0, Keycloak operator 26.8.3). The same day, on k3s with two
database instances: the Harbor steps with a job afterwards, the resume block, a login check during a switchover, and
the Gitea steps with a non-default domain (Keycloak CR without its operator). Not trialled on a Narwhal cluster: no
Argo CD, APISIX, ambient mesh or NetworkPolicy. Run it only with the cluster owner's approval (`AGENTS.md`
Boundaries), one application at a time, and finish each one before the next.
One operator at a time, and no Phase 2 run (`06-phase2-start.sh`, `provision-kakao.sh`, `vagrant provision`) or
script from it in parallel.

## 1. What happens during a rotation

The source of truth is `database/narwhal-db-credentials` (keys `harbor-password`, `gitea-password`,
`keycloak-password`). Each application holds its own copy:

| Application | Copy it reads | Picks up a new value | Argo CD |
|---|---|---|---|
| Harbor (`harbor-core`, and `harbor-jobservice` through core) | `devtools/harbor-db-credentials` | core reads it at container start, jobservice asks core at its own start: restart both, core first | owns Harbor, not this Secret |
| Gitea | PVC `app.ini`, merged from the chart's inline-config Secret | `12-gitea.sh`: the chart's `checksum/config` changes, so the pod restarts (`Recreate`) | does not own Gitea |
| Keycloak | `iam/keycloak-db-secret` | operator 26.8.3 hashes the Secret into the pod template and restarts the pod | owns the Keycloak CR, not this Secret |

Measured on the database, directly on `narwhal-db-rw` and through `narwhal-db-pooler-rw`:

- Sessions that are already open keep working after the role password changes.
- New logins with the old password fail at once; new logins with the new password work at once.
- The pooler needs no restart or reload. The three applications connect to `narwhal-db-rw`, not to the pooler.

So from step 3 until the application restarts, it keeps serving on open connections and fails only when its pool opens
a new one. That can be minutes later, or not until its next restart. A working UI is not evidence; run the checks.
`harbor-jobservice` stays `Running` with the old password and its next job that needs a new connection (garbage
collection, for example) fails with `password authentication failed`.

## 2. What is interrupted

Measured on the throwaway cluster with one probe a second (an authenticated read and a write), images already pulled.
Expect longer on a loaded cluster.

| Application | Interruption seen | Script run time |
|---|---|---|
| Harbor | `harbor-core` rolling update: at most one failed probe (about 1 s) per rotation, five rotations. Then `harbor-jobservice` restarts: running jobs (GC, replication, scan) are interrupted | `08-5-registry.sh` 12 to 44 s (measured before the jobservice restart was added) |
| Gitea | About 7 s with no answer (`Recreate`, one replica), three rotations. Argo CD cannot fetch charts meanwhile | `12-gitea.sh` about 30 s |
| Keycloak | Single instance: SSO down 9 to 24 s. The operator starts the restart 40 to 70 s after the Secret changes | `11-keycloak.sh` 79 to 89 s |

## 3. Prepare

Run on the first control-plane node, the same paths on both providers, as a user who can write `/home/vagrant` and
read `/home/vagrant/.kube/config-local`:

- Vagrant: `vagrant ssh master-1`, then `sudo -u vagrant bash`.
- Kakao: `ssh` to the node as `ubuntu`, then `sudo -i` (root), not `vagrant`: `stage-kakao-nodes.sh` gives
  `/home/vagrant` to `ubuntu`, so `vagrant` cannot create the old-password file there. Phase 2 also runs these scripts
  as root. Read from the scripts, not trialled on a Kakao node.

Use the same user for every later block, the resume block and the rollback included.

`lib.sh` turns on `set -euo pipefail`, so a failing command ends the shell it was sourced in. Start a nested shell
first; if it closes, start another and use the resume block (after a `STOP` in the first block, see section 7).

```bash
bash
```

```bash
export KUBECONFIG=/home/vagrant/.kube/config-local
source /home/vagrant/scripts/common/lib.sh
APP=harbor   # harbor, gitea or keycloak
oldfile=/home/vagrant/db-rotate-${APP}.old
primary=$(kubectl get pod -n database -l cnpg.io/cluster=narwhal-db,role=primary -o jsonpath='{.items[0].metadata.name}')
old=$(read_secret_field narwhal-db-credentials database "${APP}-password")
if [ -e "${oldfile}" ]; then
  echo "STOP: ${oldfile} exists (unfinished rotation). File kept, nothing changed; closing this shell (section 7)."
  exit 1
elif db_login_ok "${APP}" "${APP}" "${old}"; then
  if (umask 077; set -C; printf '%s\n' "${old}" > "${oldfile}") && [ "$(cat "${oldfile}")" = "${old}" ]; then
    echo "current password works, saved to ${oldfile}"
  else
    echo "STOP: could not save the old password to ${oldfile} (wrong user?). Nothing changed; closing this shell."
    rm -f "${oldfile}"
    exit 1
  fi
else
  echo "STOP: could not confirm the current password (rejected, or the database is unreachable; reason above)."
  echo "Nothing saved or changed; closing this shell (section 7)."
  exit 1
fi
```

Every `STOP` closes the nested shell, so that a later paste cannot change a password without a rollback copy. A failed
save also removes what it wrote; an existing file is never touched. Section 7 says how to go on from each.

The file holds the old password for the rollback. It survives a dead shell, a lost SSH session and a reboot, so remove
it when the rotation is finished (end of section 5 or 6).

Resume in a new nested shell (`bash` first), instead of the block above; `new` is what `narwhal-db-credentials` holds
now:

```bash
export KUBECONFIG=/home/vagrant/.kube/config-local
source /home/vagrant/scripts/common/lib.sh
APP=harbor   # the application you were rotating
oldfile=/home/vagrant/db-rotate-${APP}.old
primary=$(kubectl get pod -n database -l cnpg.io/cluster=narwhal-db,role=primary -o jsonpath='{.items[0].metadata.name}')
new=$(read_secret_field narwhal-db-credentials database "${APP}-password")
old=$(cat "${oldfile}" 2>/dev/null) || old=""
[ -n "${old}" ] || echo "STOP: no rollback copy in ${oldfile} (missing or empty): do not use section 6"
```

Then find your state in section 7.

## 4. Change the password

Use `generate_password` (letters and digits only). `12-gitea.sh` hands the value to helm on stdin, which keeps other
characters as they are in the rendered chart (rendered only, #1137); how each application reads them was not trialled.

```bash
# 1. New value, never typed and never on a command line
new=$(generate_password)
# 2. Source of truth first: if you stop here, the role still has the old password and nothing is broken
secret_patch database narwhal-db-credentials "${APP}-password=${new}"
```

```bash
# 3. The role. psql sends only a SCRAM verifier to the server, so the server log gets no password
if [ -n "${new}" ]; then
  printf '%s\n%s\n' "${new}" "${new}" |
    kubectl exec -i -n database "${primary}" -c postgres -- psql -U postgres -v ON_ERROR_STOP=1 -c "\\password ${APP}"
  db_login_ok "${APP}" "${APP}" "${new}" && echo "role accepts the new password"
else
  echo "STOP: new is empty; the role is not changed"
fi
```

Then do the matching step in section 5 straight away.

## 5. Hand it to the application and verify

This is the short path: it does not re-run Phase 2.

### Harbor

`harbor-core` first, and `harbor-jobservice` only after core is verified (it asks core for the password).

```bash
secret_patch devtools harbor-db-credentials "password=${new}"
kubectl rollout restart deployment/harbor-core -n devtools
kubectl rollout status deployment/harbor-core -n devtools --timeout=600s
if pods_env_is devtools app=harbor,component=core core POSTGRESQL_PASSWORD "${new}"; then
  echo "harbor-core has the new password"
  harbor_jobservice_sync && echo "harbor-jobservice restarted"
else
  echo "STOP: harbor-core does not have the new password; run this block again"
fi
```

Verify with a job that reads the database, a dry-run garbage collection (it deletes nothing). It takes the admin
password from `harbor-secrets`; if that was changed in the UI, use **Clean Up > Dry run** there instead.

```bash
core_ip=$(kubectl get svc harbor-core -n devtools -o jsonpath='{.spec.clusterIP}')
harbor_api() {
  printf 'user = "admin:%s"\n' "$(read_secret_field harbor-secrets devtools HARBOR_ADMIN_PASSWORD)" |
    curl -sS -K - "$@"
}
harbor_api -o /dev/null -w 'dry-run GC request: HTTP %{http_code}\n' -H 'Content-Type: application/json' \
  -d '{"schedule":{"type":"Manual"},"parameters":{"dry_run":true}}' "http://${core_ip}/api/v2.0/system/gc/schedule"
sleep 30
harbor_api "http://${core_ip}/api/v2.0/system/gc?page_size=1&sort=-creation_time"; echo
```

Expect `HTTP 201` and `"job_status":"Success"` with a `creation_time` from now. Then log in to the Harbor UI and
open a project.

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

The script applies its own defaults for everything not in the environment: `DOMAIN` (`local.narwhal.internal`, wrong
on Kakao and with a custom `BASE_DOMAIN`), `POD_NETWORK_CIDR`, `GITEA_VERSION` and `GITEA_CHART_VERSION`. Take them
from the live cluster; this block runs the script only if they agree with it:

```bash
gitea_ini() { kubectl get secret gitea-inline-config -n devtools -o "jsonpath={.data.$1}" | base64 -d | sed -n "s/^$2=//p"; }
root_url=$(gitea_ini server ROOT_URL)
domain=${root_url#https://gitea.}; domain=${domain%/}
cidr=$(gitea_ini security REVERSE_PROXY_TRUSTED_PROXIES)
sso_url=$(kubectl get keycloak -n iam -o jsonpath='{.items[0].spec.hostname.hostname}')
image=$(kubectl get deployment gitea -n devtools -o jsonpath='{.spec.template.spec.containers[0].image}')
tag=${image##*:}; version="v${tag%-rootless}"
chart_version=$(helm list -n devtools -f '^gitea$' -o yaml | sed -n 's/^ *chart: gitea-//p')
echo "DOMAIN=${domain} POD_NETWORK_CIDR=${cidr} ${version} chart ${chart_version}"
script=/home/vagrant/scripts/cluster/12-gitea.sh
if [ -z "${new:-}" ] || [ "${APP:-}" != gitea ]; then
  echo "STOP: this shell has no Gitea rotation (new unset, or APP is not gitea: section 7); nothing changed"
elif [ -n "${cidr}" ] && [ "${sso_url}" = "https://keycloak.${domain}" ] &&
   grep -qF "GITEA_VERSION:-${version}}" "${script}" &&
   grep -qF "GITEA_CHART_VERSION:-${chart_version}}" "${script}"; then
  DOMAIN="${domain}" POD_NETWORK_CIDR="${cidr}" GITEA_VERSION="${version}" GITEA_CHART_VERSION="${chart_version}" \
    bash "${script}"
else
  echo "STOP: the live cluster and this checkout disagree (Keycloak: ${sso_url}, Gitea: ${root_url}); nothing changed"
fi
```

The first `STOP` means this shell has no Gitea rotation in progress: find your state in section 7. On the other `STOP`, do
not run the script: update the checkout to the version the cluster runs (running another Gitea
version migrates its database one way), or find out why the two URLs differ. Afterwards open a repository in the UI
and check that Argo CD applications are still `Synced`.

When all checks pass: `rm "${oldfile}"`. After the last application, check that no old password is left (no output):

```bash
find /home/vagrant -maxdepth 1 -name 'db-rotate-*.old'
```

## 6. Roll back

Put the old value back the same way. This block reads it, and closes the shell when there is no copy:

```bash
new=$(cat "${oldfile}" 2>/dev/null) || new=""
if [ -z "${new}" ]; then
  echo "STOP: no rollback copy in ${oldfile} (missing or empty). Nothing changed; closing this shell."
  exit 1
fi
```

Then repeat section 4 from step 2 and the application's part of section 5. When all checks pass: `rm "${oldfile}"`, then
check that nothing is left (no output):

```bash
find /home/vagrant -maxdepth 1 -name 'db-rotate-*.old'
```

## 7. If it stops half way

| State | How it looks | What to do |
|---|---|---|
| Section 3 stopped: the file exists | An earlier rotation of this application did not finish | `bash`, run the resume block, then find your state below |
| Section 3 stopped: could not save | `STOP: could not save the old password` | Fix the cause (user, directory, disk), then run the section 3 blocks again |
| Section 3 stopped: database unreachable | `STOP: could not confirm`, and the reason above it is neither `login rejected` nor `empty password` | Fix the database or `kubectl` access, then run the section 3 blocks again |
| Section 3 stopped: the source Secret holds no password | `STOP: could not confirm` after `db_login_ok: empty password` | `bash`, run the resume block (it reports no rollback copy; there is no old value to keep), run section 4 from step 1 and the application's part of section 5, then start again at section 3 |
| Section 3 stopped: the file of a finished rotation was left behind | After the resume block, `db_login_ok "${APP}" "${APP}" "${new}"` succeeds and the application's check in section 5 passes (Harbor: the dry-run job; Keycloak: SSO login; Gitea: `admin auth list`) | `rm "${oldfile}"`, then start at section 3 |
| Section 3 stopped: current password rejected | `STOP: could not confirm` after `login rejected`: the source Secret and the role disagree | `bash`, run the resume block (it reports no rollback copy), set the role to the Secret's value (section 4 step 3 only; `${new}` must not be empty), run the application's part of section 5, then start again at section 3 |
| Source Secret changed, role not | `db_login_ok` fails with the new value, the app still works | Run section 4 step 3 with the value from `read_secret_field` |
| Role changed, application not | App works on open connections, `pods_env_is` fails | Run the application's part of section 5 |
| Application Secret changed, not restarted | `pods_env_is` fails | Restart it (section 5) |
| Harbor core restarted, jobservice not | UI works, jobs fail with `password authentication failed` | Run section 5's Harbor block again |
| Mid-rotation, source and role disagree and you do not know which is right | `db_login_ok` fails, the old-password file exists | Run section 4 again from step 1: it sets both to a fresh value |

A new shell (after a failed command, `set -e`, or a lost session) loses the variables: run the resume block in
section 3. The first block of section 3 is not the way back in: it stops while the old password file exists.

## 8. Using Phase 2 instead

Set the cluster's `DOMAIN` for a manual Phase 2 run (the Gitea block above shows where to read it): without it,
`06-phase2-start.sh` takes `BASE_DOMAIN` from `configs/cluster.env`, else `local.narwhal.internal`. On Kakao run it
through `provision-kakao.sh` with the environment of the original install.

A Phase 2 re-run also converges: `07-cnpg.sh` sets the three role passwords from `narwhal-db-credentials`, then
`08-5-registry.sh`, `11-keycloak.sh` and `12-gitea.sh` sync, restart and verify. Each of the three refuses a password
the role does not accept and leaves the application's copy unchanged. Differences from the short path:

- All three applications are off their password at the same time, for much longer.
- `08-5-registry.sh` and `11-keycloak.sh` apply their bootstrap form of Harbor and Keycloak, which Argo CD then
  reverts, with further restarts.
- `08-5-registry.sh` rolls `harbor-core` and `harbor-jobservice` on every run, changed password or not, because
  `helm upgrade` renders a new `checksum/secret`. It restarts jobservice once more after core is verified when
  `harbor-db-credentials` changed since jobservice was last stamped.
- `08-5-registry.sh` is not a critical script: in a Phase 2 run its failure is only a `WARN` line. Read the output for
  `ERROR:` or run it on its own. On its own it needs the cluster's `DOMAIN` in the environment too: its
  `HARBOR_REGISTRY` default is `harbor.${DOMAIN}`, else `harbor.local.narwhal.internal`.

Not covered here: the `narwhal` owner password (key `password`) and the S3, admin and OIDC credentials.
