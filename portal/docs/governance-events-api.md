# Governance operational events API

`GET /api/governance/events` returns Kubernetes Events as operational signals, not authoritative audit evidence. It requires `cluster-admin` and returns `{ items, truncated, evidenceKind, freshness }`; `truncated` reports when the bounded Kubernetes list reached its page cap.

`GET /api/governance/audit` remains available for compatibility and continues to return the same bare array. It is deprecated and sets `Deprecation: @1790553600` (RFC 9745 date, 2026-09-28), `X-Truncated: true|false`, and `Link: </api/governance/events>; rel="successor-version"`. New clients should use `/api/governance/events`.

Neither response represents Kubernetes Audit records or includes a user actor. Event producer identity is exposed only as `reportingComponent`.

## Kubernetes audit evidence (`GET /api/governance/audit-evidence`)

Kubernetes *audit* evidence (who did what, from the kube-apiserver audit log) is a different kind from the operational Events above and has its own route (D-357-AUDIT-INGEST). It requires `cluster-admin` and is read from Loki (`{job="kube-apiserver-audit"}`, shipped by `alloy-logs`), never from the Kubernetes Events API.

- Query: `since` is `<n>m` or `<n>h` (default `1h`, at most `24h`); `limit` is an integer from 1 to 1000 (default 200). Anything else is a 400 `{ error, reason }`; values are not clamped.
- 200: `{ evidenceKind: "k8s-audit", provenance: { source, schema }, state, truncated, rejectedCount, window, records }`. `state` is `ok`, `empty` (no lines, window shorter than 5 minutes) or `partial` (the line limit was reached, or `rejectedCount > 0`; `reason` says which). `records` hold an allowlist of audit fields; `requestObject` and `responseObject` are never returned.
- 503 `{ error, reason }` when Loki is unavailable (`http_<status>`, `timeout`, `network`, `response_too_large`, `bad_response`, `error`). `no_audit_lines` is a separate 503 reason: Loki is reachable but returned no audit lines in a window of 5 minutes or more (ingest gap, never an empty answer). An unavailable Loki is never an empty list, and no response from this route is cached (`Cache-Control: no-store`).
