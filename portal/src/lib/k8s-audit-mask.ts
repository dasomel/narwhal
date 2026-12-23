// D-1156-MASK: `requestURI` holds `kubectl exec` arguments and proxy queries (#1147), which may carry a
// secret by mistake. Values after typical secret names are replaced before a record leaves the parser;
// names, the command and everything else stay as recorded, and the originals stay in Loki and on the
// node. A HEURISTIC, not a guarantee: `-p value`, positional secrets, `user:password@` and the path are
// not recognised. Cost: now and then a harmless value is masked (`--secret <name>`). Escape hatch: the
// name list below. Linear in the input, which a caller of the API server chooses: no nested
// quantifiers, no decodeURIComponent (malformed encoding is read as it stands).

export const AUDIT_MASK = "[masked]"

// Matched at the END of a name with `-` and `_` removed: `--token-ttl` and `secretName` are not secrets.
const SECRET_NAME = /(?:password|passwd|mysqlpwd|secret|secretkey|secretaccesskey|privatekey|token|apikey|authorization|bearer)$/
const isSecretName = (name: string) => SECRET_NAME.test(name.toLowerCase().replace(/[-_]/g, ""))

const WORD = /[A-Za-z0-9_-]+/g
const SCHEME = /(?:bearer|basic|token|apikey)(?=\s|$)\s*/iy
const QUOTE = /["']/
const SPACE = /\s/
const VALUE_END = /[\s"';&|]/g
const HEADER_END = /["'\r\n]/g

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

/** Secret values inside one decoded argument or query value. */
function scan(text: string): { spans: Span[]; pending: Pending } {
  const spans: Span[] = []
  let pending: Pending
  // `--password=two words` is one argument; in a shell script the value ends at the next space.
  const firstBreak = text.search(/[\s"']/)
  const words = new RegExp(WORD)
  for (let m = words.exec(text); m; m = words.exec(text)) {
    const word = m[0]
    if (!isSecretName(word)) continue
    const name = word.toLowerCase()
    const header = name.endsWith("authorization")
    const wordEnd = m.index + word.length
    let i = wordEnd
    if (QUOTE.test(text[i] ?? "")) i++ // the closing quote of a JSON key
    i = skipSpace(text, i)
    const separator = text[i] === "=" || text[i] === ":" ? text[i] : undefined
    if (separator) i = skipSpace(text, i + 1)
    // Without `=` or `:` only an explicit option (`--password value`) or `Bearer value` names a value.
    else if (!(word.startsWith("-") || name === "bearer") || (i === wordEnd && i < text.length)) continue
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
    if (!separator && !quote && text.startsWith("--", i)) continue // the next option, not a value
    let end: number
    if (quote) {
      const close = text.indexOf(quote, i)
      end = close < 0 ? text.length : close
    } else if (separator === "=" && text.startsWith("-") && (firstBreak < 0 || m.index <= firstBreak)) {
      end = text.length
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
  const params = uri
    .slice(query + 1)
    .split("&")
    .map((param) => {
      const eq = param.indexOf("=")
      if (eq < 0) return param
      const key = decode(param.slice(0, eq)).text
      const raw = param.slice(eq + 1)
      const { text, at } = decode(raw)
      let spans: Span[]
      if (key !== "command") {
        spans = isSecretName(key) && text ? [[0, text.length]] : scan(text).spans
      } else if (pending && !text.startsWith("--")) {
        SCHEME.lastIndex = 0
        const from = pending === "header" && SCHEME.test(text) ? SCHEME.lastIndex : 0
        spans = from < text.length ? [[from, text.length]] : []
        if (spans.length > 0) pending = undefined
      } else {
        ;({ spans, pending } = scan(text))
      }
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
