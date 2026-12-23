#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2025 dasomel
//
// Asserts the build-time dependency trust boundary is still in place.
//
// Every control here is one line in a config file, which is exactly why it needs a
// check: `pnpm approve-builds` appends to onlyBuiltDependencies, a new workflow copies
// an install step without --frozen-lockfile, someone deletes .npmrc while cleaning up.
// None of those look like a security change in review.

import { readFileSync, readdirSync } from "node:fs"
import { join } from "node:path"

// D-MONO-CI: the workflows and dependabot config live in the monorepo root (../.github), as
// portal-*.yml; portal/.github is inert and no longer exists.
const WORKFLOWS_DIR = "../.github/workflows"
const portalWorkflows = () => readdirSync(WORKFLOWS_DIR).filter((f) => f.startsWith("portal-"))

const problems = []
const read = (p) => {
  try {
    return readFileSync(p, "utf8")
  } catch {
    return null
  }
}

// 1. No dependency may run an install script.
const ws = read("pnpm-workspace.yaml")
if (ws === null) {
  problems.push("pnpm-workspace.yaml is missing — the build-script policy lives there")
} else {
  if (!/^onlyBuiltDependencies:\s*\[\]\s*$/m.test(ws)) {
    problems.push(
      "pnpm-workspace.yaml: onlyBuiltDependencies must be an explicit empty list.\n" +
        "    A non-empty allowlist means some package runs code at install time; if that is\n" +
        "    intended, say so here and in the issue, do not just let approve-builds write it.",
    )
  }
  // The cooling window must NOT be set here. pnpm applies minimumReleaseAge to the whole
  // graph at resolution time, so one young transitive dependency blocks every lockfile
  // operation — with it set, every Dependabot update failed, security ones included. The
  // window is enforced on the lockfile delta instead; re-adding this key silently
  // re-breaks dependency updates and looks like a hardening change while doing it.
  if (/^minimumReleaseAge:\s*\d+\s*$/m.test(ws)) {
    problems.push(
      "pnpm-workspace.yaml: minimumReleaseAge is set again.\n" +
        "    It gates resolution of the whole graph, not the versions a change introduces, so it\n" +
        "    blocks every dependency update until the youngest package already in the lockfile\n" +
        "    matures. scripts/check-lockfile-cooling.mjs enforces the same window on the delta.",
    )
  }
}

// 1a. Dependabot's own `cooldown` reaches pnpm as the same graph-wide flag
//     (`--config.minimumReleaseAge=10080`), so setting it there re-breaks every update
//     exactly the way setting it in pnpm-workspace.yaml did. It reads as a hardening
//     change, which is why it needs a check rather than a comment.
const dependabot = read("../.github/dependabot.yml")
if (dependabot !== null && /^\s*cooldown:/m.test(dependabot)) {
  problems.push(
    "../.github/dependabot.yml: cooldown is set.\n" +
      "    Dependabot passes it to pnpm as --config.minimumReleaseAge, which fails on transitive\n" +
      "    packages already in the lockfile. scripts/check-lockfile-cooling.mjs gates the PR instead.",
  )
}

// 1b. ...and the delta gate that replaced it is still there and still runs in CI.
const cooling = read("scripts/check-lockfile-cooling.mjs")
if (cooling === null) {
  problems.push("scripts/check-lockfile-cooling.mjs is missing — nothing enforces the cooling window")
} else {
  const days = /^const COOLING_DAYS = [^\n]*?: (\d+)\s*$/m.exec(cooling)
  if (!days) {
    problems.push("scripts/check-lockfile-cooling.mjs: cannot read the default COOLING_DAYS")
  } else if (Number(days[1]) < 3) {
    problems.push(`scripts/check-lockfile-cooling.mjs: cooling window is ${days[1]} days, below the 3-day floor`)
  }
  const wiredIn = portalWorkflows()
    .map((f) => read(join(WORKFLOWS_DIR, f)) ?? "")
    .some((body) => body.includes("check-lockfile-cooling.mjs"))
  if (!wiredIn) {
    problems.push("no workflow runs scripts/check-lockfile-cooling.mjs — the gate exists but never fires")
  }
}

// 2. frozenLockfile must NOT be a config either. It applies to every install, including
//    the one whose purpose is to rewrite the lockfile, so Dependabot fails on its own
//    package.json edit with ERR_PNPM_OUTDATED_LOCKFILE. Check 3 below is the control
//    that matters: it reads the actual install lines.
if (ws !== null && /^frozenLockfile:\s*true\s*$/m.test(ws)) {
  problems.push(
    "pnpm-workspace.yaml: frozenLockfile: true is set.\n" +
      "    It also blocks the deliberate lockfile regeneration a dependency bump needs.\n" +
      "    The install lines carry --frozen-lockfile instead, which check 3 enforces.",
  )
}

// 3. Every install in CI and in the image is frozen. A bun install must additionally
//    pass --ignore-scripts, because bun does not block them the way pnpm 10 does.
const installers = /(pnpm|npm|bun)\s+(install|ci|add)\b[^\n]*/g
for (const file of [
  ...portalWorkflows().map((f) => join(WORKFLOWS_DIR, f)),
  "Dockerfile",
  "Dockerfile.dev",
]) {
  const body = read(file)
  if (!body) continue
  for (const line of body.match(installers) ?? []) {
    if (/\bnpm\s+(install|add)\b/.test(line) && !/--frozen-lockfile|npm\s+ci\b/.test(line)) {
      problems.push(`${file}: unpinned install — ${line.trim()}`)
      continue
    }
    if (/\b(pnpm|bun)\s+install\b/.test(line) && !line.includes("--frozen-lockfile")) {
      problems.push(`${file}: install without --frozen-lockfile — ${line.trim()}`)
    }
    if (/\bbun\s+install\b/.test(line) && !line.includes("--ignore-scripts")) {
      problems.push(`${file}: bun install without --ignore-scripts — ${line.trim()}`)
    }
  }
}

// 4. Every external Dockerfile FROM base image and in-cluster Kaniko Job image must
//    be pinned by an immutable @sha256:<64 hex> digest (internal stage aliases and
//    scratch are excluded).
const DIGEST_PIN_RE = /^[^@\s]+@sha256:[0-9a-f]{64}$/
for (const dockerfile of ["Dockerfile", "Dockerfile.dev", "deploy/tuning-job.Dockerfile"]) {
  const body = read(dockerfile)
  if (body === null) {
    problems.push(`${dockerfile} is missing — cannot verify base image digest pins`)
    continue
  }
  const stageAliases = new Set(["scratch"])
  let externalCount = 0
  const logicalLines = []
  let buf = ""
  for (const raw of body.split(/\r?\n/)) {
    const trimmed = raw.trim()
    if (trimmed.startsWith("#")) continue
    if (!buf && !trimmed) continue
    if (trimmed.endsWith("\\")) {
      buf += trimmed.slice(0, -1).trimEnd() + " "
      continue
    }
    logicalLines.push((buf + trimmed).trim())
    buf = ""
  }
  if (buf) logicalLines.push(buf.trim())

  for (const line of logicalLines) {
    if (!/^FROM\s+/i.test(line)) continue
    const tokens = line.split(/\s+/)
    let idx = 1
    while (idx < tokens.length && tokens[idx].startsWith("--")) idx++
    const ref = tokens[idx] ?? ""
    if (!ref) {
      problems.push(`${dockerfile}: malformed FROM instruction — ${line}`)
      continue
    }
    const stageAlias =
      tokens[idx + 1] && /^AS$/i.test(tokens[idx + 1]) && tokens[idx + 2]
        ? tokens[idx + 2].toLowerCase()
        : null
    if (!stageAliases.has(ref.toLowerCase())) {
      externalCount++
      if (!DIGEST_PIN_RE.test(ref) || ref.includes("$")) {
        problems.push(`${dockerfile}: unpinned base image (requires @sha256:<64 hex>) — ${ref}`)
      }
    }
    if (stageAlias) stageAliases.add(stageAlias)
  }
  if (externalCount === 0) {
    problems.push(`${dockerfile}: no external FROM base image found`)
  }
}

const kanikoJob = read("deploy/kaniko-build-job.yaml")
if (kanikoJob === null) {
  problems.push("deploy/kaniko-build-job.yaml is missing — cannot verify builder image digest pins")
} else {
  const imageMatches = [...kanikoJob.matchAll(/^\s*image:\s*["']?([^"'\s#]+)["']?/gm)]
  if (imageMatches.length < 2) {
    problems.push("deploy/kaniko-build-job.yaml: expected pinned git-clone and kaniko image fields")
  }
  for (const match of imageMatches) {
    const ref = match[1]
    if (!DIGEST_PIN_RE.test(ref) || ref.includes("$")) {
      problems.push(`deploy/kaniko-build-job.yaml: unpinned image (requires @sha256:<64 hex>) — ${ref}`)
    }
  }
}

// 5. Vulnerable versions that must not come back. `pnpm audit` does not list
//    GHSA-773w-m6cf-ww8g (#1133): @opentelemetry/core >=2.3.0 <=2.12.1 (fixed in 2.12.2) and
//    >=3.0.0 <=3.1.2 (fixed in 3.2.0). Prereleases count as their release number.
// A missing lockfile needs no check here: every install is --frozen-lockfile and fails without it.
const AFFECTED_CORE = [[2003000, 2012001], [3000000, 3001002]] // major * 1e6 + minor * 1e3 + patch
// Package and snapshot keys only: they sit at two spaces and have no value (or `{}`).
const CORE_KEY_RE = /^ {2}["']?@opentelemetry\/core@(.+?)["']?:[ \t\r]*(?:\{\})?[ \t\r]*$/gm
const badCore = new Set()
for (const [, spec] of (read("pnpm-lock.yaml") ?? "").matchAll(CORE_KEY_RE)) {
  // A registry key starts with the version; a tarball URL key carries it in the file name.
  const found = /(?:^|\/core-)(\d+)\.(\d+)\.(\d+)([^("']*)/.exec(spec)
  if (!found) {
    badCore.add(`cannot read the version of @opentelemetry/core@${spec}`)
    continue
  }
  const [, major, minor, patch, suffix] = found
  const rank = major * 1e6 + minor * 1e3 + Number(patch)
  if (AFFECTED_CORE.some(([low, high]) => rank >= low && rank <= high)) {
    badCore.add(`@opentelemetry/core@${major}.${minor}.${patch}${suffix.replace(/\.tgz$/, "")} is vulnerable`)
  }
}
for (const found of badCore) {
  problems.push(`pnpm-lock.yaml: ${found} (GHSA-773w-m6cf-ww8g), use >=2.12.2 on 2.x or >=3.2.0`)
}

if (problems.length) {
  console.error("supply-chain policy violations:\n")
  for (const p of problems) console.error(`  - ${p}`)
  process.exit(1)
}
console.error("supply-chain policy intact")
