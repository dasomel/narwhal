import { readFileSync } from "node:fs"
import { resolve } from "node:path"
import { fileURLToPath } from "node:url"

// Shared by cluster.test.ts and the route test (#376-S3): validates real output
// against schemas/domain-cluster-1.0.schema.json.
//
// D-DOMAIN-SCHEMA-VALIDATOR: no JSON Schema validator is a direct portal
// dependency (ajv@8 only exists transitively through eslint/next tooling and is
// not resolvable from src/), so this is a minimal STRICT validator for exactly the
// keyword subset the schema uses. It throws on any keyword it does not implement,
// so extending the schema without extending the validator fails loudly instead of
// silently validating nothing. Cost: ~60 lines to maintain. Escape hatch: add
// ajv as a devDependency and replace validateSchema with ajv.compile().

export type SchemaNode = Record<string, unknown>

const SCHEMA_PATH = resolve(fileURLToPath(new URL(".", import.meta.url)), "../../../../schemas/domain-cluster-1.0.schema.json")
const EXAMPLE_PATH = resolve(fileURLToPath(new URL(".", import.meta.url)), "../../../../schemas/examples/domain-cluster-1.0.response.json")
const ANNOTATION_KEYWORDS = new Set(["$schema", "$id", "title", "description", "$defs"])
const VALIDATION_KEYWORDS = new Set([
  "$ref", "const", "enum", "type", "required", "properties", "additionalProperties",
  "items", "pattern", "minLength", "minimum", "format",
])
const DATE_TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/

function matchesType(value: unknown, type: string): boolean {
  switch (type) {
    case "null": return value === null
    case "array": return Array.isArray(value)
    case "object": return typeof value === "object" && value !== null && !Array.isArray(value)
    case "integer": return Number.isInteger(value)
    case "number": return typeof value === "number"
    case "string": return typeof value === "string"
    case "boolean": return typeof value === "boolean"
    default: throw new Error(`unsupported type keyword value: ${type}`)
  }
}

function resolveRef(root: SchemaNode, ref: string): SchemaNode {
  const match = /^#\/\$defs\/([A-Za-z0-9]+)$/.exec(ref)
  const defs = root.$defs as Record<string, SchemaNode> | undefined
  const target = match && defs ? defs[match[1]] : undefined
  if (!target) throw new Error(`unresolvable $ref: ${ref}`)
  return target
}

export function validateSchema(root: SchemaNode, schema: SchemaNode, value: unknown, path = "$"): string[] {
  for (const key of Object.keys(schema)) {
    if (!ANNOTATION_KEYWORDS.has(key) && !VALIDATION_KEYWORDS.has(key)) throw new Error(`unsupported schema keyword: ${key}`)
  }
  if (typeof schema.$ref === "string") return validateSchema(root, resolveRef(root, schema.$ref), value, path)

  const errors: string[] = []
  if ("const" in schema && value !== schema.const) errors.push(`${path}: expected const ${JSON.stringify(schema.const)}`)
  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) errors.push(`${path}: value ${JSON.stringify(value)} not in enum`)
  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? (schema.type as string[]) : [schema.type as string]
    if (!types.some((t) => matchesType(value, t))) return [...errors, `${path}: wrong type, expected ${types.join("|")}`]
  }
  if (typeof value === "string") {
    if (typeof schema.minLength === "number" && value.length < schema.minLength) errors.push(`${path}: shorter than minLength`)
    if (typeof schema.pattern === "string" && !new RegExp(schema.pattern).test(value)) errors.push(`${path}: does not match pattern`)
    if (schema.format === "date-time" && !DATE_TIME_RE.test(value)) errors.push(`${path}: not a date-time`)
    else if (schema.format !== undefined && schema.format !== "date-time") throw new Error(`unsupported format: ${String(schema.format)}`)
  }
  if (typeof value === "number" && typeof schema.minimum === "number" && value < schema.minimum) errors.push(`${path}: below minimum`)
  if (Array.isArray(value) && schema.items) {
    value.forEach((item, i) => errors.push(...validateSchema(root, schema.items as SchemaNode, item, `${path}[${i}]`)))
  }
  if (matchesType(value, "object")) {
    const obj = value as Record<string, unknown>
    const props = (schema.properties ?? {}) as Record<string, SchemaNode>
    for (const req of (schema.required ?? []) as string[]) {
      if (!(req in obj)) errors.push(`${path}: required property '${req}' missing`)
    }
    for (const [key, v] of Object.entries(obj)) {
      if (key in props) errors.push(...validateSchema(root, props[key], v, `${path}.${key}`))
      else if (schema.additionalProperties === false) errors.push(`${path}: additional property '${key}' not allowed`)
    }
  }
  return errors
}

export const schema = JSON.parse(readFileSync(SCHEMA_PATH, "utf8")) as SchemaNode
export const example = JSON.parse(readFileSync(EXAMPLE_PATH, "utf8")) as Record<string, unknown> & { clusters: Array<Record<string, unknown>> }
export const validateResponse = (value: unknown) => validateSchema(schema, schema, value)
export const validateCluster = (value: unknown) => validateSchema(schema, { $ref: "#/$defs/ClusterDomainObject" }, value)

// Generic loaders for the envelope-based domain schemas (#376 policies/permissions, R454).
const SCHEMAS_DIR = resolve(fileURLToPath(new URL(".", import.meta.url)), "../../../../schemas")
export const loadSchema = (name: string) => JSON.parse(readFileSync(resolve(SCHEMAS_DIR, `${name}-1.0.schema.json`), "utf8")) as SchemaNode
export const loadExample = (name: string, kind: "supported" | "partial" | "unavailable") =>
  JSON.parse(readFileSync(resolve(SCHEMAS_DIR, "examples", `${name}-1.0.${kind}.response.json`), "utf8")) as Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
export const validateAgainst = (rootSchema: SchemaNode, value: unknown) => validateSchema(rootSchema, rootSchema, value)
