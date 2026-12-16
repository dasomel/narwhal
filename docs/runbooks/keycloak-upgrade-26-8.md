# Runbook: Keycloak 26.5.7 to 26.8.2 live upgrade (local single-node cluster)

Status: live-trialled once on the local single-node cluster (2026-12-14, see
`.agents/evals/traces/2026-12-keycloak-latest.json`); the order in section 4 is the corrected one from that
trial. Run it only with the cluster owner's approval (`AGENTS.md` Boundaries), one step at a time, and record the result of each
gate before the next step.

## 1. What changes

| Item | 26.5.7 | 26.6.4 | 26.7.5 | 26.8.2 |
|---|---|---|---|---|
| Keycloak CRD versions | `v2alpha1` (stored) | `v2beta1` stored, `v2alpha1` served and deprecated | same | same |
| Operator CRDs | Keycloak, RealmImport | same | plus KeycloakOIDCClient, KeycloakSAMLClient | same |
| Operator RBAC | `keycloak-operator-role` (iam) holds Secrets, ConfigMaps, Pods | same | Role removed; the same rules move into upstream `keycloakcontroller-cluster-role` | same as 26.7 |
| DB schema | | `OFFLINE_CLIENT_SESSION` indexes and `REALM_ID` backfill (downtime) | `displayName` search, parameterized scopes migrated | offline session index rebuild, login failures stored in DB |

Sources: upgrade guide pages `changes-26_6_0` through `changes-26_8_1` in `docs/documentation/upgrading/topics/changes/`
of `github.com/keycloak/keycloak` at tag 26.8.2, and the `kubernetes/` manifests of `keycloak-k8s-resources`.

### keycloak/keycloak#48030

The regression: from 26.6.0 the operator creates resources with `v2beta1` owner references while
existing ones carry `v2alpha1`, so every PATCH returns 409 and the instance cannot be updated.
Fix: PR #48213 (closes #48030), merged to `main` 2026-04-20. The 26.6 line carries it as backport
commit `d049675a` (#48281), contained in 26.6.2 and 26.6.4; 26.6.0 and 26.6.1 are affected. 26.7.5 and
26.8.2 do not contain `d049675a`; they get the fix through the `main` commit `1cf71251`. Narwhal's first
hop lands on 26.6.4, so the fix is present at every step. If a stuck reconcile still appears, the issue
thread's workaround is to rewrite the five owner references (`service/keycloak-service`,
`service/keycloak-discovery`, `secret/keycloak-initial-admin`, `networkpolicy/keycloak-network-policy`,
`statefulset/keycloak`) to `k8s.keycloak.org/v2beta1`.

### CR migration v2alpha1 to v2beta1

The 26.6+ CRD has identical schemas for both versions and no conversion webhook, so the migration is
an `apiVersion` change only. Done in `gitops/charts/narwhal-platform/templates/keycloak-cr.yaml` and in
the bootstrap heredoc of `scripts/cluster/11-keycloak.sh`. Applying the new CRD makes `v2beta1` the
storage version; the stored object keeps its old encoding until it is rewritten, and
`status.storedVersions` lists both. Do not remove `v2alpha1` from `storedVersions` in this change.
Velero backups taken earlier contain `v2alpha1` objects, which the new CRD still serves.

### Other upgrade-guide items checked

- 26.6.2 introspection audience check and UserInfo rejecting lightweight tokens: no Narwhal client
  uses lightweight access tokens or token introspection (grep of `scripts/cluster`).
- 26.6 truststore auto-discovery, zero-downtime rolling updates: no custom truststore, one instance.
- 26.7 FreeMarker 2.3.32 defaults and login theme changes: the Narwhal theme overrides only
  `info.ftl` (plain constructs, no `?api`) plus CSS/JS. Rendering against 26.8.2 is untested.
- 26.8 login-failure storage in the database, client secret rotation and SCIM defaults, the
  `stateless` cluster-name rule (feature not enabled), the OIDC client Secret label (no
  KeycloakOIDCClient CRs): no config change needed.
- Kubernetes support: upstream `docs/guides/server/supported-configurations.adoc` (26.8.2) lists
  OpenShift 4.18-4.21 (Kubernetes API 1.31-1.34) and treats other distributions as best effort; the
  operator CI (`.github/workflows/operator-ci.yml`, 26.6.4 / 26.7.5 / 26.8.2) tests Kubernetes v1.35.0.
  No statement covers 1.36 or 1.37, so those stay untested.

## 2. Ownership

| Object | Owner | Applied by |
|---|---|---|
| Keycloak CRDs, operator Deployment, operator RBAC | bootstrap | `scripts/cluster/11-keycloak.sh` (manifests from the airgap bundle) |
| Keycloak CR, theme ConfigMap | GitOps | Gitea chart `narwhal-platform`, Argo CD |
| Realm, clients, mappers | scripts | `11-1`, `11-2`, `11-3`, `13-2` through kcadm |

Argo CD does not own the operator or CRDs, so a Gitea push alone does not upgrade the operator.

## 3. Before you start

1. Back up the database first. Keycloak state lives only in the `keycloak` database of CNPG `narwhal-db`
   (namespace `database`). The schema migration is one-way; a rollback of the image does not undo it.

   ```bash
   kubectl --context narwhal -n database apply -f - <<'EOF'
   apiVersion: postgresql.cnpg.io/v1
   kind: Backup
   metadata:
     name: keycloak-pre-26-8
   spec:
     cluster:
       name: narwhal-db
   EOF
   kubectl --context narwhal -n database wait backups.postgresql.cnpg.io/keycloak-pre-26-8 \
     --for=jsonpath='{.status.phase}'=completed --timeout=15m
   ```

   Also take a logical dump of the one database, kept outside the cluster:

   ```bash
   P=$(kubectl --context narwhal -n database get pod -l cnpg.io/cluster=narwhal-db,role=primary -o name | head -1)
   kubectl --context narwhal -n database exec "${P}" -- pg_dump -U postgres -Fc keycloak > keycloak-pre-26-8.dump
   ```

   Use `backups.postgresql.cnpg.io`, never the bare `backup` resource name.
2. Record the running versions and the realm baseline:
   `kubectl -n iam get keycloak keycloak -o jsonpath='{.status.image}'`, the operator image, and
   `bash scripts/test/test-sso.sh` output (or the sections that apply) as the pre-upgrade baseline.
3. Check `OFFLINE_CLIENT_SESSION` row count. Above 300000 rows 26.6 skips the new indexes during migration
   and logs the SQL; below that the migration runs inline. The 26.6 `REALM_ID` backfill needs downtime and
   must not run next to an old Keycloak, which is satisfied by the single-instance StatefulSet.
4. Mirror the new images (`quay.io/keycloak/keycloak` and `keycloak-operator` for the step's version) to the
   airgap registry by the digests in `scripts/airgap/lib/image-digests.tsv` and refresh the manifest bundle.

## 4. Order, per minor step (26.6.4, then 26.7.5, then 26.8.2)

Each step is one commit; stop and gate after each. The order below is mandatory. Measured live
2026-12-14: applying the operator before the Gitea CR push (or the reverse, with the operator running) lets
the operator roll the pod with a seed init image that does not match the server. The 26.6.4 server then
crashed with `java.lang.RuntimeException: Wrong class path version` (`lib/quarkus` emptyDir seeded by the
26.5.7 init), the StatefulSet never replaced the never-Ready pod, and SSO was down for about 30 minutes.

The CRDs come first because the 26.5.7 CRD serves only `v2alpha1`: pushing the `v2beta1` CR before the
CRD is updated fails the Argo CD sync with "no matches for kind". Applying CRDs is safe with the operator
at 0, and the 26.6+ CRDs serve both versions.

0. Apply the new CRDs from the new bundle: Keycloak and RealmImport, plus (26.7+) KeycloakOIDCClient and
   KeycloakSAMLClient. Confirm
   `kubectl get crd keycloaks.k8s.keycloak.org -o jsonpath='{.spec.versions[*].name}'` shows `v2beta1 v2alpha1`
   (from 26.6.4 on). `scripts/cluster/11-keycloak.sh` does this before its parity guard, but it stops at the
   guard until step 2 is done, so run the CRD applies by hand here (the `kubectl apply -f` lines of
   section "1. CRDs" in the script).
1. Scale the operator to 0: `kubectl -n iam scale deployment/keycloak-operator --replicas=0`.
2. GitOps: push the chart and template changes to Gitea `narwhal-gitops` (init image, plus the
   `apiVersion: v2beta1` change on the first step) and let `narwhal-platform` sync. The image is set by the
   operator from `RELATED_IMAGE_KEYCLOAK`; the CR sets no `spec.image`.
3. Confirm the pod did not roll: the `keycloak-0` pod UID and `statefulset/keycloak`
   `.metadata.generation` are unchanged.
4. Apply the operator and RBAC from the new bundle by rerunning `scripts/cluster/11-keycloak.sh` with the
   step's `KEYCLOAK_VERSION`. In order it applies the CRDs again, checks the parity guard
   (D-KC-INIT-PARITY: refuses when the existing CR init image is not the pinned version, i.e. when step 2
   was skipped; `KEYCLOAK_SKIP_INIT_PARITY=1` bypasses it and recreates the outage order, so do not use it),
   applies `kubernetes.yml`, deletes the stale `Role/keycloak-operator-role` and
   `RoleBinding/keycloak-operator-role-binding` in `iam` (`--ignore-not-found`), applies
   `scripts/cluster/keycloak-operator-rbac.yaml` (narrowing manifest second; R427), and patches the operator
   liveness probe (R348). Then scale the operator to 1 if it is still at 0:
   `kubectl -n iam scale deployment/keycloak-operator --replicas=1`. The pod rolls once and the schema
   migration runs at its first start (watch `kubectl -n iam logs keycloak-0 -c keycloak`). Read the operator
   log for 409 or CRD errors (#48030 signature). A short burst of status-patch conflict lines while the old
   pod terminates is expected (seen once in 26.7.5, no recurrence).

Recovery if the order was violated and the pod is stuck CrashLoopBackOff with `Wrong class path version`:
delete `keycloak-0` once (`kubectl -n iam delete pod keycloak-0`) so the StatefulSet recreates it on the
matching revision. The database is untouched in that state (no migration ran).

## 5. Gates after each step

- `kubectl -n iam get keycloak keycloak` reports Ready, `statefulset/keycloak` 1/1, `keycloak-initial-admin`
  and `keycloak-service` still owned by the CR.
- Issuer and discovery: `https://keycloak.<domain>/realms/narwhal/.well-known/openid-configuration` returns
  the expected `issuer` (no `:9443`), `/health/ready` on 9000 is 200.
- Realm and SSO: `bash scripts/test/test-sso.sh` (realm `narwhal`, clients for kube-apiserver, Argo CD,
  Grafana, Portal), a real browser login to Portal and to the apiserver `kubectl oidc-login` path,
  the Narwhal login theme rendering (light and dark) and the logout-success redirect page.
- kcadm: `13-2` and the `11-x` config scripts exec into the pod with the stdin password form; run a
  read-only `kcadm.sh get realms/narwhal` through that path.
- `python3 scripts/test/lib/check-keycloak-operator-rbac.py` is static; confirm live that
  `kubectl auth can-i get secrets -n kube-system --as=system:serviceaccount:iam:keycloak-operator` and the same
  for `configmaps` and `pods` in `kube-system` are `no`, and that `get secrets`, `get configmaps` and `list pods`
  in `iam` are `yes`.
- The Velero server RBAC (`gitops/resources/velero-server-rbac.yaml`) lists the two new kinds
  `keycloakoidcclients` and `keycloaksamlclients` in its read and write rules.

## 6. Rollback

- Before the pod rolls (CRD and operator steps only): revert the Gitea push and re-apply the previous
  operator manifest. Keep the 26.6 CRDs once applied: they serve both versions, and the 26.5.7 CRD serves only
  `v2alpha1`, so going back past 26.6 is untested and not planned.
- After the schema migration has run: restore, do not downgrade the image. Scale the operator to 0, delete the
  Keycloak CR (the database is external, so state is not lost with it), restore the `keycloak` database from
  the CNPG backup (`Cluster.spec.bootstrap.recovery` into a new cluster, or `pg_restore -c` of the dump into the
  existing database) and reinstall the previous operator and CR.
- Each step's pod is stateless, so a failed rollout that did not reach the migration is undone by reverting the
  chart commit and the operator manifest.

## 7. Patch step 26.8.2 to 26.8.3

Same operator-first-to-0 order as section 4 (one pod roll, schema migration at first start). Read from upstream
2026-12-16: the four operator CRDs are byte-identical to 26.8.2 (same sha256 in
`scripts/airgap/lib/binary-checksums.tsv`), so step 0 is a no-op; `kubernetes.yml` differs only in version
labels, the two `RELATED_IMAGE_KEYCLOAK` values, the operator image and Quarkus build annotations (3.40.2), so
the RBAC and `keycloak-operator-rbac.yaml` need no change besides the version label. The theme is untouched
(only admin-ui source and `messages_en.properties` changed upstream; the Narwhal admin theme overrides no bundle).

- Release 26.8.3 (2026-12-15) is a security roll-up (CVE-2026-18967, -97176, -105302, -107604, -109082, -114438,
  -116470, -116468, -117627, -117859, -117688, -118030, -118947, -118959, -119605, -135100, -133222, -127227,
  -133434, -133431, -133227, -114461, -112206 plus dependency CVEs); take it rather than waiting.
- Migration items checked against Narwhal (`scripts/cluster/11-*.sh`, no IdP brokering, SAML, CIBA, PAR, SCIM,
  Kerberos or Trusted Hosts policy in use): realm default client scopes now need `manage-realm`
  (`11-2-keycloak-config.sh` updates `default-default-client-scopes` as the master `realm-admin`, which has it);
  protocol mappers are validated on client write/import (the scripts create `oidc-audience-mapper`,
  `oidc-group-membership-mapper`, `oidc-usermodel-property-mapper`, none a session-note mapper; watch the
  `11-3` client creation for HTTP 400 on live); client URI validation also checks web origins.
- Live check additions to section 5: `bash scripts/cluster/11-2-keycloak-config.sh` and `11-3-keycloak-clients.sh`
  re-run idempotently with no HTTP 400, and the realm JSON export from kcadm still lists the same clients.
- Rollback: as section 6 (restore from the CNPG backup after the migration ran; do not downgrade the image).
