# Governance operational events API

`GET /api/governance/events` returns Kubernetes Events as operational signals, not authoritative audit evidence. It requires `cluster-admin` and returns `{ items, truncated, evidenceKind, freshness }`; `truncated` reports when the bounded Kubernetes list reached its page cap.

`GET /api/governance/audit` remains available for compatibility and continues to return the same bare array. It is deprecated and sets `Deprecation: @1790553600` (RFC 9745 date, 2026-09-28), `X-Truncated: true|false`, and `Link: </api/governance/events>; rel="successor-version"`. New clients should use `/api/governance/events`.

Neither response represents Kubernetes Audit records or includes a user actor. Event producer identity is exposed only as `reportingComponent`.

## Kubernetes audit evidence (`GET /api/governance/audit-evidence`)

Kubernetes *audit* evidence (who did what, from the kube-apiserver audit log) is a different kind from the operational Events above and has its own route (D-357-AUDIT-INGEST). It requires `cluster-admin` and is read from Loki (`{job="kube-apiserver-audit"}`, shipped by `alloy-logs`), never from the Kubernetes Events API.

- Query: `since` is `<n>m` or `<n>h` (default `1h`, at most `24h`); `limit` is an integer from 1 to 1000 (default 200). Anything else is a 400 `{ error, reason }`; values are not clamped.
- 200: `{ evidenceKind: "k8s-audit", provenance: { source, schema }, state, truncated, rejectedCount, window, records }`. `state` is `ok`, `empty` (no lines, window shorter than 5 minutes) or `partial` (see `reason`: `truncated` = the line limit was reached; `rejected_lines` = `rejectedCount > 0`; the other reasons are described under "Large answers" below). `records` hold an allowlist of audit fields; `requestObject` and `responseObject` are never returned.
- The parser does not drop an event because of a field value (#1150). The parser rejects lines over 1 MiB. Over-long field values are cut: `requestURI` at 2048 characters, `userAgent` and usernames at 512, groups at 64, `sourceIPs` at 16 (the last one, the connecting peer, is kept), `auditID`, `verb`, group names and `objectRef` fields at 256, authorization annotations at 1024. A cut record lists the field in `truncatedFields` (for example `["requestURI"]`). A cut group list is deduplicated, keeps `system:masters`, `kubeadm:cluster-admins` and `oidc:cluster-admin` first, then other `system:` groups, and gives the original number in `groupCount` next to `groups`; other groups may be missing.
- `omittedFields` lists values the record could not take: a missing or blank `auditID`, `verb` or `username` (the value is `""`; a failed authentication has no user), an unknown `level` or a status code outside 100-599 (the field is absent). No actor is ever filled in. An absent user and a blank user name both give `""`; an unauthenticated request is recognised by `responseStatusCode` 401.
- A UI or export must show these marks next to the value: a cut value is not complete, and `""` is not a name.
- `auditID` is not unique: a client chooses it with the `Audit-ID` header. Do not use it as a key or to deduplicate.
- The arguments of `exec` are in the `requestURI` query, so the end of a long command is not in this answer; namespace, pod and subresource come from `objectRef`. The complete line is in the audit log file on the control-plane node.
- A line over 131072 bytes reaches Loki already shortened by the cluster's log pipeline, which marks it with a top-level `narwhalTruncated` (#1155). Its `cutFields` (values cut) and `droppedFrom` (objects that had entries left out, for example `user.extra` or `annotations`) are added to `truncatedFields`, and `groupCount` gives the original number of groups. Such a value can be shorter than the caps above, because the pipeline cuts in bytes. Only known field names are taken from the mark. A caller cannot set this key: the API server writes only the fields of its audit event.
- A line is still rejected (counted in `rejectedCount`) if it is not an audit event (not JSON, wrong `apiVersion` or `kind`, a field of the wrong type), cannot be placed (missing or unknown `stage`, malformed timestamp), or is over 1 MiB.
- 503 `{ error, reason }` when Loki is unavailable (`http_<status>`, `timeout`, `network`, `response_too_large`, `bad_response`, `error`; `response_too_large` only when not one event could be read, see below). `no_audit_lines` is a separate 503 reason: Loki is reachable but returned no audit lines in a window of 5 minutes or more (ingest gap, never an empty answer). An unavailable Loki is never an empty list, and no response from this route is cached (`Cache-Control: no-store`).

### Large answers (#1156)

One answer of Loki may be at most 4 MiB, and a normal window is one request. When the answer is larger, the portal reads the window again in small pieces, newest first. This can take up to 24 requests, 32 MiB of log lines (checked between pieces, so at most 36 MiB are kept) and 15 seconds. The 15 seconds limit when a later request may start and how long it may take; the first request keeps its own timeout and retries. The response has the same shape. If everything up to `limit` could be read, the state is what it would have been for one answer.

Otherwise `state` is `partial` and `reason` is the first that applies. A UI must show it next to the list, so that nobody takes the list for the whole window.

| `reason` | What is missing |
|---|---|
| `response_too_large` | A request or byte bound was reached. The records are the newest ones; older events of the window were not read. |
| `timeout`, `network`, `http_<status>`, `bad_response`, `error` | A later request failed or the time ran out. The records are the newest ones, as above. |
| `oversized_entries` | The events at one or more nanosecond timestamps did not fit into one answer (one very large line, or many events with the same timestamp) and were left out, possibly together with others of the same timestamp. The rest of the window was read. `records` can be empty. |

`truncated` still means only that `limit` was reached, and `rejectedCount` counts only lines that were read. A smaller `since` does not reach the older events of a `response_too_large` answer, because the window always ends now; they are in Loki and in the audit log files on the control-plane nodes.
