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

1. **Portal.** Roll out 1.2.2 or later, which sends the tenant. With an older one, step 3 makes the audit route answer
   503 `http_401` and shows the runtime events of the security page as an empty list, because those versions hide the
   error (#1180).
2. **Alloy, Falcosidekick, Grafana.** Set `auth_enabled` in `gitops/charts/narwhal-apps/templates/loki.yaml` to `false`
   in the working tree only, push to Gitea and wait until these three show the tenant:

   ```bash
   kubectl -n monitoring get cm -o yaml | grep -c 'tenant_id = "fake"'          # 1 or more
   kubectl -n monitoring get cm -o yaml | grep -A1 'stage.tenant {'             # value = "audit"
   kubectl -n monitoring get cm grafana-datasources-extra -o yaml | grep -A1 secureJsonData
   kubectl -n security-system get secret falco-falcosidekick -o jsonpath='{.data.LOKI_TENANT}' | base64 -d; echo   # fake
   kubectl -n security-system rollout status deploy/falco-falcosidekick   # the pod reads the Secret only at start
   ```

   Alloy and Grafana reload their configuration without a restart; give them two minutes after the ConfigMaps changed.
3. **Loki.** Restore `auth_enabled: true`, push, and wait for `kubectl -n monitoring rollout status sts/loki`.
4. **Hide the old audit lines**, at once, from a machine with cluster-admin access:

   ```bash
   scripts/ops/hide-old-audit-log.sh
   ```

   It takes up to five minutes and ends with `Done: no audit line is readable in the platform tenant`. It adds a Loki
   delete request; with `deletion_mode: filter-only` (D-1152-HIDE) Loki filters the lines out of every query and
   erases nothing. They leave the storage with their 90 day retention. The script first prints the kubectl context and
   the API server it uses.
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

## Older audit events

The portal shows at most 24 hours. Older events are read by a cluster-admin through the port-forward above, with
`X-Scope-OrgID: audit`. Events from before the switch need the delete request to be cancelled first, which makes them
readable in Grafana again: `GET /loki/api/v1/delete` lists it, `DELETE /loki/api/v1/delete?request_id=<id>&force=true`
cancels it (both with `X-Scope-OrgID: fake`). Run step 4 again afterwards.

## What this does not stop

`X-Scope-OrgID` is not a login. Whoever can reach Loki can name any tenant:

- the pods admitted by `loki-ingress-policy` (Alloy, Grafana, Prometheus, the portal, Falcosidekick, the waypoint, Loki),
  so also anyone who can run a pod with their labels or `exec`/port-forward in those namespaces;
- a Grafana server admin (`cluster-admin`), who can create a data source for tenant `audit`. The same person may read the
  audit log in the portal.

## Rollback

`auth_enabled: false` makes Loki read and write `fake` only: new audit lines are readable in Grafana again, and the lines
in `audit` are not readable by anyone until tenants are on again.
