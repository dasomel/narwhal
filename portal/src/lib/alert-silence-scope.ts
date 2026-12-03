import { namespaceVisible, type EffectiveScope } from "./scope"

export interface SilenceMatcher {
  name: string
  value: string
  isRegex: boolean
  // Absent means a positive match (Alertmanager's default); `false` is `!=` / `!~`.
  isEqual?: boolean
}

export type SilenceScopeVerdict = { ok: true } | { ok: false; status: 400 | 403; message: string }

// portal#34: a regex matcher whose pattern, once anchored, matches any string — the
// exact shape that lets a broad matcher select alerts outside the caller's intended
// target. Anchoring first so ".*foo" (narrower than it looks unanchored) isn't
// mistaken for a catch-all.
const CATCH_ALL_REGEX_RE = /^(\.\*|\.\+|\(\.\*\)|\(\.\+\))+$/

/**
 * portal#34: resolves the matcher set's target namespace and rejects anything a
 * non-admin isn't authorized to silence. Takes an already-resolved `scope`
 * (src/lib/scope.ts's getEffectiveScope) rather than raw groups/teams — same shape
 * as isEventFiltered/assertAppAccessible, and keeps this pure/synchronous-shaped
 * for direct unit testing with a fake scope.
 *
 * - Any `isRegex` matcher matching a catch-all pattern is rejected outright —
 *   regardless of role, a silence that matches every alert value on some label is
 *   almost never the intent and is exactly the "broad matcher" risk this issue flags.
 * - cluster-admin may silence with or without a namespace matcher (global allowed).
 * - Everyone else MUST supply only exact, positive (non-regex, not `!=`/`!~`) `namespace`
 *   matchers whose values are in their visible scope — a namespace-less/global silence,
 *   or a regex or negative namespace matcher that could span namespaces, is
 *   elevated-authorization-only.
 * - `action: "expire"` skips the catch-all-regex rejection (create-only) so a legacy
 *   catch-all silence is denied by the scope rules above instead.
 */
export function checkSilenceScope(
  matchers: SilenceMatcher[],
  role: string,
  scope: EffectiveScope,
  action: "create" | "expire" = "create",
): SilenceScopeVerdict {
  // Create only: expiring a legacy catch-all silence falls through to the normal scope denial.
  if (action === "create") {
    for (const m of matchers) {
      if (m.isRegex && CATCH_ALL_REGEX_RE.test(m.value.trim())) {
        return { ok: false, status: 400, message: `matcher '${m.name}' is a catch-all regex — narrow it` }
      }
    }
  }

  if (role === "cluster-admin") return { ok: true }

  const namespaceMatchers = matchers.filter((m) => m.name === "namespace")
  if (namespaceMatchers.length === 0) {
    return { ok: false, status: 403, message: "a namespace-less (global) silence requires cluster-admin" }
  }
  if (namespaceMatchers.some((m) => m.isEqual === false)) {
    return { ok: false, status: 403, message: "a negative namespace matcher requires cluster-admin" }
  }
  if (namespaceMatchers.some((m) => m.isRegex)) {
    return { ok: false, status: 403, message: "the namespace matcher must be an exact match for non-admin roles" }
  }

  const outOfScope = namespaceMatchers.find((m) => !namespaceVisible(m.value, scope))
  if (!scope.hasMapping || outOfScope) {
    const namespace = outOfScope?.value ?? namespaceMatchers[0].value
    return { ok: false, status: 403, message: `not authorized for namespace '${namespace}'` }
  }
  return { ok: true }
}
