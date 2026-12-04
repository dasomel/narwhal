import { NextResponse } from "next/server"
import { DEFAULT_CLUSTER_ID } from "./cluster-registry"
import { K8sClusterContextError, K8sReaderUnavailableError } from "./k8s-client"
import { isValidClusterId } from "@/types/cluster"

// 360-S3: the `?cluster_id=` contract /api/cluster established (portal#21), shared by the
// read routes migrated in this slice. Absent = DEFAULT_CLUSTER_ID. A malformed id is a 400 here;
// an unknown id (400) or an unconfigured one (503) surfaces as K8sClusterContextError from the
// scope/k8s layer and is mapped by clusterContextErrorResponse — never a 500 and never a
// fallback to the primary cluster.
export function isDefaultClusterId(clusterId: string): boolean {
  return clusterId === DEFAULT_CLUSTER_ID
}

// Trailing-argument tuple for the lib helpers: the default cluster is called exactly as before
// this slice (no extra argument), so its call shape is byte-identical.
export function clusterTail(clusterId: string): [] | [string] {
  return isDefaultClusterId(clusterId) ? [] : [clusterId]
}

export function parseClusterId(searchParams: URLSearchParams): { clusterId: string } | { error: NextResponse } {
  const clusterId = searchParams.get("cluster_id") ?? DEFAULT_CLUSTER_ID
  if (!isValidClusterId(clusterId)) {
    return { error: NextResponse.json({ error: "ValidationError", message: "cluster_id is not a valid cluster id", field: "cluster_id" }, { status: 400 }) }
  }
  return { clusterId }
}

export function clusterContextErrorResponse(err: unknown, clusterId: string): NextResponse | null {
  if (!(err instanceof K8sClusterContextError)) return null
  return err.status === 400
    ? NextResponse.json({ error: "ValidationError", message: err.kind === "malformed" ? "cluster_id is not a valid cluster id" : `cluster '${clusterId}' is not registered`, field: "cluster_id" }, { status: 400 })
    : NextResponse.json({ error: "cluster credentials are not configured", cluster_id: clusterId }, { status: 503 })
}

// D-READER-UNAVAILABLE (360): a reader whose upstream read failed is 503 with a stable body.
// No upstream text, status or message is echoed; the detail is in the server log.
export function readerUnavailableResponse(err: unknown, clusterId: string): NextResponse | null {
  if (!(err instanceof K8sReaderUnavailableError)) return null
  return NextResponse.json({ error: "upstream unavailable", cluster_id: clusterId }, { status: 503 })
}
