"use client"
import { useId, useState } from "react"
import { useMutation } from "@tanstack/react-query"
import { useSession } from "next-auth/react"
import { useT } from "@/lib/i18n-client"
import {
  AutoSyncRefusedError,
  isAutoSyncRefusal,
  RollbackOutcomeError,
  rollbackErrorMessage,
} from "./rollback-outcome"
import { rollbackRequest } from "./rollback-request"
import { revisionLabel, type ArgoRevisionFields } from "@/lib/argo-revision"
import { Badge } from "@/components/ui/badge"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"

interface HistoryEntry extends ArgoRevisionFields {
  id: number
  deployedAt: string
}

interface ServiceActionsProps {
  name: string
  history?: HistoryEntry[]
  /** #1117: Argo CD refuses to roll back such an app. */
  autoSync: boolean
  /** #1117: Argo CD refused a rollback for that reason, possibly before `autoSync` caught up. */
  autoSyncRefused: boolean
  onAutoSyncRefusal: (refused: boolean) => void
}

export function ServiceActions({
  name,
  history = [],
  autoSync,
  autoSyncRefused,
  onAutoSyncRefusal,
}: ServiceActionsProps) {
  const t = useT()
  const autoSyncNoteId = useId()
  const { data: session } = useSession()
  const role = (session?.user as { role?: string })?.role ?? "guest"
  const canSync = role === "cluster-admin" || role === "developer"
  const canRollback = role === "cluster-admin"

  const [selectedId, setSelectedId] = useState<number | "">("")
  const [feedback, setFeedback] = useState<{ ok: boolean; msg: string } | null>(null)
  const [syncDialogOpen, setSyncDialogOpen] = useState(false)
  const [rollbackDialogOpen, setRollbackDialogOpen] = useState(false)

  const syncMutation = useMutation({
    mutationFn: () =>
      fetch(`/api/catalog/${encodeURIComponent(name)}/sync`, { method: "POST" }).then((r) => {
        if (!r.ok) throw new Error(r.statusText)
        return r.json()
      }),
    onSuccess: () => setFeedback({ ok: true, msg: t("svcAction.syncOk") }),
    onError: () => setFeedback({ ok: false, msg: t("svcAction.error") }),
  })

  const rollbackMutation = useMutation({
    mutationFn: (historyId: number) => {
      const { url, init } = rollbackRequest(name, historyId)
      return fetch(url, init).then(async (r) => {
        if (!r.ok) {
          if (await isAutoSyncRefusal(r)) throw new AutoSyncRefusedError()
          const msg = await rollbackErrorMessage(r)
          throw msg ? new RollbackOutcomeError(msg) : new Error(r.statusText)
        }
        return r.json()
      })
    },
    onSuccess: () => setFeedback({ ok: true, msg: t("svcAction.rollbackOk") }),
    // #47: only server-classified unknown/rejected text is shown; everything else stays generic.
    onError: (err) => {
      // #1117: the sentence is too long for the badge; the notice below the controls shows it.
      if (err instanceof AutoSyncRefusedError) return onAutoSyncRefusal(true)
      setFeedback({ ok: false, msg: err instanceof RollbackOutcomeError ? err.message : t("svcAction.error") })
    },
  })

  function handleSync() {
    setSyncDialogOpen(true)
  }

  function handleRollback() {
    if (selectedId === "") return
    const entry = history.find((h) => h.id === selectedId)
    if (!entry) return
    setRollbackDialogOpen(true)
  }

  function confirmSync() {
    setSyncDialogOpen(false)
    setFeedback(null)
    syncMutation.mutate()
  }

  function confirmRollback() {
    setRollbackDialogOpen(false)
    setFeedback(null)
    // A refetch can drop the selected entry from history while the dialog is open.
    if (!rollbackEntry) return
    onAutoSyncRefusal(false)
    rollbackMutation.mutate(rollbackEntry.id)
  }

  const isBusy = syncMutation.isPending || rollbackMutation.isPending
  // Undefined while auto-sync is on, so a dialog opened before a refetch cannot confirm either.
  const rollbackEntry = autoSync ? undefined : history.find((h) => h.id === selectedId)

  const showAutoSyncNote = canRollback && (autoSyncRefused || (autoSync && history.length > 0))
  const describedBy = showAutoSyncNote ? autoSyncNoteId : undefined

  return (
    <>
      <div className="flex flex-wrap items-center gap-3">
        {canSync && (
          <button
            onClick={handleSync}
            disabled={isBusy}
            className="inline-flex items-center px-3 py-1.5 rounded-md bg-blue-600 text-white text-sm font-medium hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
          >
            {syncMutation.isPending ? "..." : t("svcAction.sync")}
          </button>
        )}

        {canRollback && history.length > 0 && (
          <div className="flex items-center gap-2">
            <select
              value={selectedId}
              onChange={(e) => setSelectedId(e.target.value === "" ? "" : Number(e.target.value))}
              disabled={autoSync}
              aria-describedby={describedBy}
              className="text-sm border border-border rounded-md px-2 py-1.5 bg-background focus:outline-none focus:ring-2 focus:ring-ring disabled:opacity-50 disabled:cursor-not-allowed"
            >
              <option value="">{t("svcAction.selectRevision")}</option>
              {history.map((h) => (
                <option key={h.id} value={h.id}>
                  {revisionLabel(h, { short: true }) ?? "-"} — {new Date(h.deployedAt).toLocaleString()}
                </option>
              ))}
            </select>
            <button
              onClick={handleRollback}
              disabled={isBusy || !rollbackEntry}
              aria-describedby={describedBy}
              className="inline-flex items-center px-3 py-1.5 rounded-md bg-amber-500 text-white text-sm font-medium hover:bg-amber-600 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
            >
              {rollbackMutation.isPending ? "..." : t("svcAction.rollback")}
            </button>
          </div>
        )}

        {feedback && (
          <Badge className={feedback.ok ? "bg-narwhal-success/15 text-narwhal-success" : "bg-narwhal-danger/15 text-narwhal-danger"}>
            {feedback.msg}
          </Badge>
        )}

        {showAutoSyncNote && (
          <p id={autoSyncNoteId} className="w-0 min-w-full text-xs text-muted-foreground">
            {t("svcAction.rollbackAutoSync")}
          </p>
        )}
      </div>

      {/* Sync confirm dialog */}
      <AlertDialog open={syncDialogOpen} onOpenChange={setSyncDialogOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("svcAction.sync")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("svcAction.confirmSync", { name })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={confirmSync}>{t("svcAction.sync")}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Rollback confirm dialog */}
      <AlertDialog open={rollbackDialogOpen} onOpenChange={setRollbackDialogOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("svcAction.rollback")}</AlertDialogTitle>
            <AlertDialogDescription>
              {autoSync
                ? t("svcAction.rollbackAutoSync")
                : rollbackEntry
                  ? t("svcAction.confirmRollback", { name, revision: revisionLabel(rollbackEntry) ?? "-" })
                  : ""}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={confirmRollback} disabled={!rollbackEntry}>{t("svcAction.rollback")}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}
