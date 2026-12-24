// D-1156-MASK: `requestURI` holds `kubectl exec` arguments and proxy queries (#1147), which may carry a
// secret by mistake. Values after typical secret names are replaced before a record leaves the parser;
// the originals stay in Loki and on the node. A HEURISTIC, not a guarantee: `-p value`, positional
// secrets, `user:password@` and the path are not recognised.
// Rule for how far a value reaches: outside a script, when in doubt mask to the end of the argument;
// inside a script (`sh -c`), when in doubt mask the value and keep the following command visible.
// Cost: harmless values are sometimes masked, and a caller can use the mask on purpose to hide part of
// a command (a quoted value, `x;rm`), so a record with `maskedFields` has to be checked in Loki.
// Escape hatch: the name list below. Linear in the input, which a caller of the API server chooses: no
// nested quantifiers, no decodeURIComponent (malformed encoding is read as it stands).

export const AUDIT_MASK = "[masked]"

// Matched at the END of a name with `-` and `_` removed: `--token-ttl` and `secretName` are not secrets.
const SECRET_NAME = /(?:password|passwd|mysqlpwd|secret|secretkey|secretaccesskey|privatekey|token|apikey|authorization|bearer)$/
const isSecretName = (name: string) => SECRET_NAME.test(name.toLowerCase().replace(/\[\w{0,32}\]$/, "").replace(/[-_]/g, ""))
/** Kubernetes selectors name what was asked for; they hold no secret values. */
const SELECTORS = new Set(["labelSelector", "fieldSelector"])

const WORD = /[A-Za-z0-9_-]+/g
const SCHEME = /(?:bearer|basic|token|apikey)(?=\s|$)\s*/iy
const QUOTE = /["']/
const INDEX = /\[\w{0,32}\]/y
/** What `NAME=value` as a whole argument starts with, `--env=` and `name[0]` included. */
const NOT_ASSIGNMENT = /[^A-Za-z0-9_.=[\]-]/
// A script is the first operand after `-c`, `-lc`, `-ce` and the like OF A SHELL or `su`: `find -exec`,
// `git -c` and unknown programs are not one, so their arguments are masked to the end.
const SHELL = /(?:^|\/)(?:ba|z|a|da|k|fi)?sh$/
const SU = /(?:^|\/)su$/
/** `-o`, `-euo`, `+O`: the operand after it is the name of an option (`pipefail`). */
const NAMED_OPTION = /^[-+][a-zA-Z]*[oO]$/
const SCRIPT_FLAG = /^-(?!exec)[a-z]*c[a-z]*$/
const SHELL_OPTION = /^(?:--|[-+][a-z]+)$/i
/** A PEM private key block is a secret wherever it stands; certificates and public keys are not. */
const KEY_BEGIN = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY/g
const KEY_END = /-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/g
/** `NAME=value ` before the next assignment in one argument. */
const LEADING_ASSIGNMENT = /[A-Za-z0-9_.-]+=\S*\s+/y
/** `f"…"`, `rb'…'`. Not `password=b' ; ls`, where the quote closes an outer string. */
const STRING_PREFIX = /[rbfu]{1,2}(?=["'][^\s;&|)"'])/iy
const SPACE = /\s/
const VALUE_END = /[\s"';&|]/g
// `;` only before a space: AWS signatures hold `host;x-amz-date`.
const HEADER_END = /["'\r\n]|;(?=\s)/g

/** What the next exec argument is expected to be. */
type Pending = "value" | "header" | undefined
type Span = [number, number]

function skipSpace(text: string, i: number): number {
  while (i < text.length && SPACE.test(text[i])) i++
  return i
}

function find(re: RegExp, text: string, from: number): number {
  re.lastIndex = from
  return re.exec(text)?.index ?? text.length
}

const escapedQuote = (text: string, i: number) => text[i] === "\\" && QUOTE.test(text[i + 1] ?? "")

/** Where a quoted value ends: `"a\"b"` and, in JSON escaped once more (`\"a\"`), `\\\"` stay inside it. */
function closingQuote(text: string, quote: string, from: number, escaped: boolean): number {
  for (let at = text.indexOf(quote, from); at >= 0; at = text.indexOf(quote, at + 1)) {
    if (quote === "'" && !escaped) return at
    let slashes = 0
    while (text[at - 1 - slashes] === "\\") slashes++
    if (escaped ? slashes % 4 === 1 : slashes % 2 === 0) return escaped ? at - 1 : at
  }
  return text.length
}

/** After the END line of the private key block that begins at `begin`; the end of `text` without one. */
function keyEnd(text: string, begin: number): number {
  KEY_END.lastIndex = begin
  return KEY_END.exec(text) ? KEY_END.lastIndex : text.length
}

/** `spans` together with every private key block in `text`, in order and without overlaps. */
function withKeys(text: string, spans: Span[]): Span[] {
  const all = [...spans]
  const begin = new RegExp(KEY_BEGIN)
  for (let m = begin.exec(text); m; m = begin.exec(text)) {
    begin.lastIndex = keyEnd(text, m.index)
    all.push([m.index, begin.lastIndex])
  }
  const merged: Span[] = []
  for (const [start, end] of all.sort((a, b) => a[0] - b[0])) {
    const last = merged.at(-1)
    if (last && start <= last[1]) last[1] = Math.max(last[1], end)
    else merged.push([start, end])
  }
  return merged
}

/** Where the leading `NAME=value ` assignments of an argument end. */
function afterAssignments(text: string): number {
  let at = 0
  LEADING_ASSIGNMENT.lastIndex = 0
  while (LEADING_ASSIGNMENT.test(text)) at = LEADING_ASSIGNMENT.lastIndex
  return at
}

/** Secret values inside one decoded argument or query value. */
function scan(text: string, script = false): { spans: Span[]; pending: Pending } {
  const spans: Span[] = []
  let pending: Pending
  // Up to here the argument is assignments only: `A=1 PASSWORD=ab cd`.
  const assigned = afterAssignments(text)
  const other = text.slice(assigned).search(NOT_ASSIGNMENT)
  const firstOther = other < 0 ? text.length : assigned + other
  const words = new RegExp(WORD)
  for (let m = words.exec(text); m; m = words.exec(text)) {
    const word = m[0]
    if (!isSecretName(word)) continue
    const name = word.toLowerCase()
    const header = name.endsWith("authorization")
    const wordEnd = m.index + word.length
    let i = wordEnd
    INDEX.lastIndex = i
    if (INDEX.test(text)) i = INDEX.lastIndex
    // The closing quote of a JSON key, escaped or not.
    if (escapedQuote(text, i)) i += 2
    else if (QUOTE.test(text[i] ?? "")) i++
    i = skipSpace(text, i)
    const separator = text[i] === "=" || text[i] === ":" ? text[i] : undefined
    if (separator) i = skipSpace(text, i + 1)
    // Without `=` or `:` only an explicit option (`--password value`) or `Bearer value` names a value.
    else if (!(word.startsWith("-") || name === "bearer") || (i === wordEnd && i < text.length)) continue
    const valueStart = i
    STRING_PREFIX.lastIndex = i
    if (STRING_PREFIX.test(text)) i = STRING_PREFIX.lastIndex
    const escaped = escapedQuote(text, i)
    if (escaped) i++
    const quote = QUOTE.test(text[i] ?? "") ? text[i] : undefined
    if (quote) i++
    if (header) {
      SCHEME.lastIndex = i
      if (SCHEME.test(text)) i = SCHEME.lastIndex
    }
    if (i >= text.length) {
      pending = header || name === "bearer" ? "header" : "value"
      break
    }
    const pem = text.startsWith("-----BEGIN", i)
    if (!separator && !quote && !pem && text.startsWith("--", i)) continue // the next option, not a value
    let end: number
    if (!script && separator && m.index < firstOther) {
      // The argument is `NAME=value` or `Name: value`: all that follows belongs to the value.
      i = header ? i : valueStart
      end = text.length
    } else if (!script && header) {
      end = text.length
    } else if (pem && !quote) {
      KEY_BEGIN.lastIndex = i
      end = KEY_BEGIN.exec(text)?.index === i ? keyEnd(text, i) : text.length
    } else if (quote) {
      end = closingQuote(text, quote, i, escaped)
    } else {
      end = find(header ? HEADER_END : VALUE_END, text, i)
    }
    if (end > i) {
      spans.push([i, end])
      words.lastIndex = end
    }
  }
  return { spans, pending }
}

/** Percent- and `+`-decode, keeping where each decoded character starts in `raw`. Never throws. */
function decode(raw: string): { text: string; at: number[] } {
  const chars: string[] = []
  const at: number[] = []
  for (let i = 0; i < raw.length; i++) {
    at.push(i)
    if (raw[i] === "%" && /^[0-9a-f]{2}$/i.test(raw.slice(i + 1, i + 3))) {
      chars.push(String.fromCharCode(parseInt(raw.slice(i + 1, i + 3), 16)))
      i += 2
    } else {
      chars.push(raw[i] === "+" ? " " : raw[i])
    }
  }
  at.push(raw.length)
  return { text: chars.join(""), at }
}

/** Mask secret-looking values in the query of a `requestURI`. `masked` is false when nothing changed. */
export function maskRequestURI(uri: string): { uri: string; masked: boolean } {
  const query = uri.indexOf("?")
  if (query < 0) return { uri, masked: false }
  let masked = false
  let pending: Pending
  let shell = false // the last operand named a shell
  let script = false // the next operand is its script
  let user = false // the operand after `su` may be the user
  let named = false // the next operand is the value of `-o`
  const params = uri
    .slice(query + 1)
    .split("&")
    .map((param) => {
      const eq = param.indexOf("=")
      if (eq < 0) return param
      const key = decode(param.slice(0, eq)).text
      if (SELECTORS.has(key)) return param
      const raw = param.slice(eq + 1)
      const { text, at } = decode(raw)
      let spans: Span[]
      if (key !== "command") {
        spans = isSecretName(key) && text ? [[0, text.length]] : scan(text).spans
      } else {
        const option = script && SHELL_OPTION.test(text) // `sh -c -- script`, `sh -c -e script`
        const inScript = script && !option
        if (!option) script = shell && SCRIPT_FLAG.test(text)
        if (NAMED_OPTION.test(text)) {
          named = shell
        } else if (!/^[-+]/.test(text)) {
          if (named) named = false
          else if (user) user = false
          else {
            user = SU.test(text)
            shell = user || SHELL.test(text)
          }
        }
        if (pending && (text === "=" || text === ":")) {
          spans = [] // `--password = value` as three arguments
        } else if (pending && (!text.startsWith("--") || text.startsWith("-----BEGIN"))) {
          SCHEME.lastIndex = 0
          const from = pending === "header" && SCHEME.test(text) ? SCHEME.lastIndex : 0
          spans = from < text.length ? [[from, text.length]] : []
          if (spans.length > 0) pending = undefined
        } else {
          ;({ spans, pending } = scan(text, inScript))
        }
      }
      spans = withKeys(text, spans)
      if (spans.length === 0) return param
      masked = true
      let out = ""
      let done = 0
      for (const [start, end] of spans) {
        out += raw.slice(done, at[start]) + AUDIT_MASK
        done = at[end]
      }
      return `${param.slice(0, eq + 1)}${out}${raw.slice(done)}`
    })
  return masked ? { uri: `${uri.slice(0, query + 1)}${params.join("&")}`, masked } : { uri, masked }
}
