"use client"

import { useEffect, useState } from "react"
import type { LiveEvent } from "@/types/live"

export type StreamStatus = "connecting" | "live" | "reconnecting" | "disconnected"

export interface LiveStreamState {
  events: LiveEvent[]
  status: StreamStatus
}

const MAX_EVENTS = 500

// An HTTP error (503 while namespaces are unread) closes an EventSource for good: the browser
// does not retry it, so this does. Returns the stop function.
const RETRY_MS = 30_000

export function connectLiveStream(
  onStatus: (status: StreamStatus) => void,
  onEvent: (event: LiveEvent) => void,
  open: () => EventSource = () => new EventSource("/api/events/stream"),
): () => void {
  let es: EventSource
  let timer: ReturnType<typeof setTimeout> | undefined

  function connect() {
    es = open()

    es.addEventListener("open", () => {
      onStatus("live")
    })

    es.addEventListener("live", (e: MessageEvent) => {
      try {
        onEvent(JSON.parse(e.data) as LiveEvent)
      } catch {
        // malformed JSON — silently ignore
      }
    })

    es.addEventListener("error", () => {
      if (es.readyState === EventSource.CONNECTING) {
        onStatus("reconnecting")
      } else if (es.readyState === EventSource.CLOSED) {
        onStatus("disconnected")
        timer = setTimeout(connect, RETRY_MS)
      }
    })
  }

  connect()

  return () => {
    clearTimeout(timer)
    es.close()
  }
}

export function useLiveStream(): LiveStreamState {
  const [events, setEvents] = useState<LiveEvent[]>([])
  const [status, setStatus] = useState<StreamStatus>("connecting")

  useEffect(
    () =>
      connectLiveStream(setStatus, (event) => {
        setEvents((prev) => {
          const next = [event, ...prev]
          return next.length > MAX_EVENTS ? next.slice(0, MAX_EVENTS) : next
        })
      }),
    [],
  )

  return { events, status }
}
