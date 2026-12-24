"use client"

import { fetchRoutes } from "./routes-table"
import { fetchUsers } from "./users-table"
import { fetchGroups } from "./groups-table"
import { useQuery } from "@tanstack/react-query"
import { useEffect } from "react"

export function SettingsPrewarmer() {
  // Pre-warm the cache for all settings tabs so switching is instant
  const usersQuery = useQuery({
    queryKey: ["settings-users"],
    queryFn: () => fetchUsers(),
    staleTime: 60_000,
  })

  const groupsQuery = useQuery({
    queryKey: ["settings-groups"],
    queryFn: fetchGroups,
    staleTime: 60_000,
  })

  const routesQuery = useQuery({
    queryKey: ["apisix-routes"],
    queryFn: fetchRoutes,
    staleTime: 60_000,
  })

  // We don't render anything, just trigger background fetches
  return null
}
