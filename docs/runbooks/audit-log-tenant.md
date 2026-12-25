# Runbook: move the Kubernetes audit log out of Grafana (Loki tenants, #1152)

Loki keeps the apiserver audit log in tenant `audit` and everything else in tenant `fake` (D-1152-TENANTS).
Grafana's data source is fixed to `fake`; only the portal (`cluster-admin`) asks for `audit`. `fake` is the name Loki
itself used while it ran without tenants, so older platform logs stay where Grafana reads them. Older **audit** lines
are there too, and stay readable in Grafana until step 4 is done.

A new cluster needs none of this: the bootstrap starts with the tenants.

## Order

Clients first, Loki last. A Loki without tenants ignores the header, so every client can be updated early. A Loki with
tenants answers 401 to a client that sends none, and Alloy does not retry a 401: those lines are lost to Loki
(audit lines stay in `/var/log/kubernetes/audit/` on the node). `LogShippingDropped` reports that for Alloy; nothing does
for Falcosidekick.

**Name the files in every push.** `scripts/gitops/push-to-gitea.sh` without a path mirrors all of `gitops/`, so in step 1
or 2 it would switch Loki together with its clients. Compare each file with the copy in Gitea first: a push replaces the
file as a whole, chart version included, so a copy that lags behind also gets an upgrade of Grafana, Falco or Alloy.

1. **Portal.** Roll out 1.2.2 or later, which sends the tenant:

   ```bash
   scripts/gitops/push-to-gitea.sh "chore(portal): roll out 1.2.2" charts/narwhal-platform/templates/narwhal-portal-k8s.yaml
   ```

   With an older portal, step 3 makes the audit route answer 503 `http_401` and shows the runtime events of the security
   page as an empty list, because those versions hide the error (#1180).
2. **Alloy, Falcosidekick, Grafana.** Push their files without `loki.yaml`:

   ```bash
   T=charts/narwhal-apps/templates
   scripts/gitops/push-to-gitea.sh "fix(observability): name the Loki tenant (#1152)" \
     "$T/k8s-monitoring.yaml" "$T/falco.yaml" "$T/prometheus-stack.yaml" resources/grafana-datasources.yaml
   ```

   Wait until all three show the tenant:

   ```bash
   kubectl -n monitoring get cm -o yaml | grep -c 'tenant_id = "fake"'          # 1 or more
   kubectl -n monitoring get cm -o yaml | grep -A1 'stage.tenant {'             # value = "audit"
   kubectl -n monitoring get cm grafana-datasources-extra -o yaml | grep -A1 secureJsonData
   kubectl -n security-system get secret falco-falcosidekick -o jsonpath='{.data.LOKI_TENANT}' | base64 -d; echo   # fake
   kubectl -n security-system rollout status deploy/falco-falcosidekick   # the pod reads the Secret only at start
   ```

   Alloy reloads its configuration without a restart; give it two minutes after the ConfigMaps changed. The new role
   mapping is in `grafana.ini`, so also wait for `kubectl -n monitoring rollout status deploy/prometheus-stack-grafana`.
3. **Loki** (`auth_enabled: true`) and the alerts:

   ```bash
   scripts/gitops/push-to-gitea.sh "fix(observability): run Loki with tenants (#1152)" \
     charts/narwhal-apps/templates/loki.yaml resources/prometheus-alerts.yaml
   kubectl -n monitoring rollout status sts/loki
   ```

   The second command returns at once if Argo CD has not synced yet. The first check under "Check" must answer 401; until
   then the script of step 4 refuses to run.
4. **Hide the old audit lines**, at once, from a machine with cluster-admin access:

   ```bash
   scripts/ops/hide-old-audit-log.sh
   ```

   It takes up to five minutes and ends with `Done: no audit line is readable in the platform tenant`. It adds a Loki
   delete request; with `deletion_mode: filter-only` (D-1152-HIDE) Loki filters the lines out of every query and
   erases nothing. They leave the storage with their 90 day retention. The script first prints the kubectl context and
   the API server it uses.

   **If it ends with an error, treat the old audit lines as still readable in Grafana.** Fix the cause (Loki or the
   port-forward) and run it again; that is safe. If the error came after `Delete request added`, a second request may be
   added, which does no harm.
5. **Run the script again about 10 minutes later**, and after any crash of Loki in between. Loki uploads its delete
   requests to the bucket every 5 minutes; a Loki that dies before that forgets the request, and the lines are readable
   again. `nothing to do` means that the request is still there.

**The portal's audit list is incomplete for up to 24 hours after step 3, without saying so.** A window that reaches back
before the switch can answer `ok` with only the events after it, because the older ones are in `fake`. Write down the
time of the switch and do not read such a window as "nothing happened before". Windows that start after the switch are
complete. For the older events see "Older audit events".

## Check

```bash
kubectl -n monitoring port-forward svc/loki 3100:3100 &
Q='query={job="kube-apiserver-audit"}'; U=http://127.0.0.1:3100/loki/api/v1/query_range
curl -s -o /dev/null -w '%{http_code}\n' -G "$U" --data-urlencode "$Q"                       # 401
curl -s -G -H 'X-Scope-OrgID: audit' "$U" --data-urlencode "$Q" --data-urlencode limit=1     # one line
curl -s -G -H 'X-Scope-OrgID: fake' "$U" --data-urlencode "$Q" --data-urlencode since=720h   # "result":[]
```

As a Grafana user of each group (`dev`, `view`, `guest`), with the value of the browser's `grafana_session` cookie:

```bash
G=https://grafana.local.narwhal.internal
for t in fake audit 'audit|fake'; do
  curl -sk -G -b "grafana_session=${S}" -H "X-Scope-OrgID: $t" "$G/api/datasources/proxy/uid/loki/loki/api/v1/query_range" \
    --data-urlencode "$Q" --data-urlencode since=720h; echo                                  # "result":[] each time
done
```

A user in none of the four groups must be refused at login. Grafana sets roles only at login, so a session or a Viewer
membership from before the change stays until that session ends; delete the user in Grafana to end it now.

## Alert `LogShippingDropped` after a gap in the metrics

The alert can fire once, wrongly, when Prometheus could not scrape Alloy for about 10 minutes and the counter was already
above 0. Look at the counter itself over a range that starts before the gap, for the pod in the alert:
`loki_write_dropped_entries_total{component_id="loki.write.loki",pod="<pod>"}`. The alert is false only if the counter had
the same value before the gap. A higher value, or a pod without a sample before the gap, means that lines were lost:
follow the response steps in `docs/common/unified-observability-contract.md`. `increase(...)` being 0 now proves nothing;
it is also 0 after a real loss that has ended.

## Older audit events

The portal shows at most 24 hours. Older events are read by a cluster-admin through the port-forward above, with
`X-Scope-OrgID: audit`. Events from before the switch need the delete request to be cancelled first, which makes them
readable in Grafana again: `GET /loki/api/v1/delete` lists it, `DELETE /loki/api/v1/delete?request_id=<id>&force=true`
cancels it; if several are listed, cancel each one (both with `X-Scope-OrgID: fake`). Run step 4 again afterwards.

## What this does not stop

`X-Scope-OrgID` is not a login. Whoever can reach Loki can name any tenant:

- the pods admitted by `loki-ingress-policy` (Alloy, Grafana, Prometheus, the portal, Falcosidekick, the waypoint, Loki),
  so also anyone who can run a pod with their labels or `exec`/port-forward in those namespaces;
- a Grafana server admin (`cluster-admin`), who can create a data source for tenant `audit`. The same person may read the
  audit log in the portal.

## Rollback

`auth_enabled: false` makes Loki read and write `fake` only: new audit lines are readable in Grafana again, and the lines
in `audit` are not readable by anyone until tenants are on again.
