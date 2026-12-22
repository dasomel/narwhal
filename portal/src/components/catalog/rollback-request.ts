/** The rollback call the catalog UI makes; the body field must match what the route reads. */
export function rollbackRequest(name: string, historyId: number): { url: string; init: RequestInit } {
  return {
    url: `/api/catalog/${encodeURIComponent(name)}/rollback`,
    init: {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: historyId }),
    },
  }
}
