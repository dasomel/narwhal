import { readFileSync } from "node:fs"
import { join } from "node:path"
import { describe, expect, it } from "vitest"

// #1180: `node server.js` has no npm_package_version, so both reported a fixed 0.1.0.
describe("reported portal version", () => {
  it.each(["app/api/health/status/route.ts", "instrumentation.ts"])("%s takes the built-in version", (file) => {
    const source = readFileSync(join(__dirname, "../../..", file), "utf8")
    expect(source).toContain("getAppVersion().version")
    expect(source).not.toContain("npm_package_version")
  })
})
