import { describe, expect, it } from "vitest"
import { readdirSync, readFileSync, statSync } from "node:fs"
import path from "node:path"
import { OUTBOUND_HTTP_EXCEPTIONS } from "./http-client"

// Static guard for portal#378: a server-side raw outbound call must go through
// fetchWithPolicy or be listed, with a reason, in OUTBOUND_HTTP_EXCEPTIONS.

const SRC = path.resolve(__dirname, "..")
const PORTAL_ROOT = path.resolve(SRC, "..")

// Raw fetch( (not fetchWithPolicy( / .fetch(), node:http(s) request/get, sockets.
const RAW_OUTBOUND = [
  /(?<![.\w$])fetch\s*\(/,
  /\b(?:http|https)\.(?:request|get)\s*\(/,
  /import\s*\{[^}]*\b(?:request|get)\b[^}]*\}\s*from\s*["'](?:node:)?https?["']/,
  /\bnew\s+(?:WebSocket|EventSource)\s*\(/,
]

function stripComments(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1")
}

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name)
    if (statSync(full).isDirectory()) {
      if (name === "__fixtures__" || name === "__tests__") continue
      walk(full, out)
    } else if (/\.(ts|tsx)$/.test(name) && !/\.(test|spec)\.tsx?$/.test(name)) {
      out.push(full)
    }
  }
  return out
}

function isBrowserSide(rel: string, source: string): boolean {
  if (rel.startsWith("src/components/") || rel.startsWith("src/hooks/")) return true
  return /^\s*(?:\/\/[^\n]*\n|\/\*[\s\S]*?\*\/\s*)*["']use client["']/.test(source)
}

function findRawOutbound(rel: string, source: string): boolean {
  if (isBrowserSide(rel, source)) return false
  const code = stripComments(source)
  return RAW_OUTBOUND.some((re) => re.test(code))
}

describe("outbound HTTP policy (portal#378)", () => {
  it("allows a raw upstream call only in OUTBOUND_HTTP_EXCEPTIONS", () => {
    const offenders = walk(SRC)
      .map((file) => ({ rel: path.relative(PORTAL_ROOT, file).split(path.sep).join("/"), file }))
      .filter(({ rel, file }) => findRawOutbound(rel, readFileSync(file, "utf8")) && !(rel in OUTBOUND_HTTP_EXCEPTIONS))
      .map(({ rel }) => rel)
    expect(offenders, "use fetchWithPolicy (src/lib/http-client.ts) or add a reasoned OUTBOUND_HTTP_EXCEPTIONS entry").toEqual([])
  })

  it("keeps every exception real: the file exists, still has a raw call, and states a reason", () => {
    for (const [rel, reason] of Object.entries(OUTBOUND_HTTP_EXCEPTIONS)) {
      expect(reason.length, rel).toBeGreaterThan(20)
      const source = readFileSync(path.join(PORTAL_ROOT, rel), "utf8")
      expect(findRawOutbound(rel, source), `${rel} no longer has a raw call; drop its exception`).toBe(true)
    }
  })

  it("detects raw calls but not fetchWithPolicy, comments, or browser-side files", () => {
    expect(findRawOutbound("src/lib/x.ts", "await fetch(url)")).toBe(true)
    expect(findRawOutbound("src/app/api/x/route.ts", "const r = await fetch(`${a}/b`)")).toBe(true)
    expect(findRawOutbound("src/lib/x.ts", 'import { request } from "https"')).toBe(true)
    expect(findRawOutbound("src/lib/x.ts", "await fetchWithPolicy(url)")).toBe(false)
    expect(findRawOutbound("src/lib/x.ts", "// fetch(url) is wrapped\n/* fetch(x) */")).toBe(false)
    expect(findRawOutbound("src/lib/x.ts", "guard.fetch(url)")).toBe(false)
    expect(findRawOutbound("src/components/x.tsx", "fetch('/api/x')")).toBe(false)
    expect(findRawOutbound("src/lib/scope-guard.ts", '"use client"\n\nawait fetch(input)')).toBe(false)
  })
})
