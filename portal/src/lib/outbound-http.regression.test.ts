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
  /\bglobalThis\.fetch\s*\(/,
  /\bfrom\s*["'](?:node:)?undici["']/,
  /\brequire\s*\(\s*["'](?:node:)?undici["']\s*\)/,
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

// D-SCAN-378: no path-based skip (a server-only file under src/components or src/hooks
// is scanned); only the "use client" directive marks a file browser-side.
function isBrowserSide(source: string): boolean {
  return /^\s*(?:\/\/[^\n]*\n|\/\*[\s\S]*?\*\/\s*)*["']use client["']/.test(source)
}

function findRawOutbound(_rel: string, source: string): boolean {
  if (isBrowserSide(source)) return false
  const code = stripComments(source)
  if (RAW_OUTBOUND.some((re) => re.test(code))) return true
  // A namespace/default import of node:http(s) counts only when its alias is used with .request/.get.
  // matchAll: every import statement counts, and each may bind a default alias and a `* as` alias
  // (`import https, { Agent } from "https"`, `import d, * as n from "http"`).
  for (const m of code.matchAll(/import\s+([^;'"]+?)\s+from\s*["'](?:node:)?https?["']/g)) {
    const clause = m[1]
    const aliases = [
      ...[...clause.matchAll(/\*\s+as\s+(\w+)/g)].map((a) => a[1]),
      ...(/^(\w+)\s*(?:,|$)/.exec(clause.trim()) ? [/^(\w+)/.exec(clause.trim())![1]] : []),
    ]
    if (aliases.some((alias) => new RegExp(`\\b${alias}\\.(?:request|get)\\s*\\(`).test(code))) return true
  }
  return false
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

  it("detects raw calls but not fetchWithPolicy, comments, or \"use client\" files", () => {
    expect(findRawOutbound("src/lib/x.ts", "await fetch(url)")).toBe(true)
    expect(findRawOutbound("src/app/api/x/route.ts", "const r = await fetch(`${a}/b`)")).toBe(true)
    expect(findRawOutbound("src/lib/x.ts", 'import { request } from "https"')).toBe(true)
    expect(findRawOutbound("src/lib/x.ts", "await globalThis.fetch(url)")).toBe(true)
    expect(findRawOutbound("src/lib/x.ts", 'import { fetch } from "undici"')).toBe(true)
    expect(findRawOutbound("src/lib/x.ts", 'import * as undici from "node:undici"')).toBe(true)
    expect(findRawOutbound("src/lib/x.ts", 'import * as nodeHttps from "node:https"\nnodeHttps.request(o)')).toBe(true)
    expect(findRawOutbound("src/lib/x.ts", 'import http from "http"\nhttp.get(u)')).toBe(true)
    expect(findRawOutbound("src/lib/x.ts", 'import * as h from "https"\nh.get(u)')).toBe(true)
    expect(findRawOutbound("src/lib/x.ts", 'import * as h from "node:http"\nh.STATUS_CODES')).toBe(false)
    expect(findRawOutbound("src/lib/x.ts", 'import https, { Agent } from "https"\nhttps.request(o)')).toBe(true)
    expect(findRawOutbound("src/lib/x.ts", 'import http from "http"\nimport https, { Agent } from "https"\nhttps.get(u)')).toBe(true)
    expect(findRawOutbound("src/lib/x.ts", 'import d, * as n from "node:http"\nn.request(o)')).toBe(true)
    expect(findRawOutbound("src/components/x.tsx", "await fetch(url)")).toBe(true)
    expect(findRawOutbound("src/lib/x.ts", "await fetchWithPolicy(url)")).toBe(false)
    expect(findRawOutbound("src/lib/x.ts", "// fetch(url) is wrapped\n/* fetch(x) */")).toBe(false)
    expect(findRawOutbound("src/lib/x.ts", "guard.fetch(url)")).toBe(false)
    expect(findRawOutbound("src/components/x.tsx", '"use client"\nfetch("/api/x")')).toBe(false)
    expect(findRawOutbound("src/lib/scope-guard.ts", '"use client"\n\nawait fetch(input)')).toBe(false)
  })
})
