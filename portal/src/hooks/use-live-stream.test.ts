import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { connectLiveStream } from "./use-live-stream"

// An HTTP error (503 while namespaces are unread) closes an EventSource for good.
class FakeSource {
  static CONNECTING = 0
  static CLOSED = 2
  readyState = 0
  listeners: Record<string, () => void> = {}
  close = vi.fn()
  addEventListener(type: string, listener: () => void) { this.listeners[type] = listener }
  fail(readyState: number) { this.readyState = readyState; this.listeners.error() }
}

describe("connectLiveStream", () => {
  const sources: FakeSource[] = []
  const connect = () => connectLiveStream(vi.fn(), vi.fn(), () => { const s = new FakeSource(); sources.push(s); return s as never })
  beforeEach(() => { vi.useFakeTimers(); vi.stubGlobal("EventSource", FakeSource); sources.length = 0 })
  afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals() })

  it("opens a new stream 30s after a closed one, and not before", () => {
    connect()
    sources[0].fail(FakeSource.CLOSED)
    vi.advanceTimersByTime(29_999)
    expect(sources).toHaveLength(1)
    vi.advanceTimersByTime(1)
    expect(sources).toHaveLength(2)
  })

  it("leaves the browser's own reconnect alone, and stops retrying when closed", () => {
    const stop = connect()
    sources[0].fail(FakeSource.CONNECTING)
    vi.advanceTimersByTime(60_000)
    expect(sources).toHaveLength(1)
    sources[0].fail(FakeSource.CLOSED)
    stop()
    vi.advanceTimersByTime(60_000)
    expect(sources).toHaveLength(1)
  })
})
