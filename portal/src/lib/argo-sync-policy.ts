// Kept apart from argocd.ts (server only) so client components can import it.
export interface ArgoSyncPolicy {
  automated?: { enabled?: boolean }
}

/**
 * #1117: Argo CD's own rule (v3.6.7 SyncPolicy.IsAutomatedSyncEnabled, pkg/apis/application/v1alpha1/types.go);
 * its Rollback API refuses with FailedPrecondition when this is true.
 */
export function isAutoSyncEnabled(policy: ArgoSyncPolicy | undefined): boolean {
  return Boolean(policy?.automated) && policy?.automated?.enabled !== false
}
