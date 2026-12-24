/**
 * Minimal JSON Schema (draft 2020-12) validator for the contract tests, built
 * on nothing but the language. It implements exactly the keywords
 * `schemas/action-receipt-v1.schema.json` uses and THROWS on any other
 * keyword, so a schema edit can never be silently ignored by the test.
 *
 * Semantics follow the spec: string lengths count Unicode code points,
 * `pattern` is an unanchored ECMA-262 regex (the schema anchors its own),
 * "integer" is any number with a zero fractional part.
 */

type Schema = boolean | { readonly [keyword: string]: unknown };

const ANNOTATIONS = new Set(["$schema", "$id", "$comment", "title", "description"]);
const ASSERTIONS = new Set([
  "$ref",
  "$defs",
  "type",
  "const",
  "enum",
  "pattern",
  "minLength",
  "maxLength",
  "minimum",
  "maximum",
  "properties",
  "required",
  "additionalProperties",
  "propertyNames",
  "dependentRequired",
  "items",
  "minItems",
  "maxItems",
  "allOf",
  "not",
  "if",
  "then",
  "else",
]);

export class UnsupportedKeywordError extends Error {}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function typeOf(v: unknown): string {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  if (typeof v === "number") return Number.isInteger(v) ? "integer" : "number";
  return typeof v;
}

function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => deepEqual(x, b[i]));
  if (isObject(a) && isObject(b)) {
    const ka = Object.keys(a);
    return ka.length === Object.keys(b).length && ka.every((k) => Object.hasOwn(b, k) && deepEqual(a[k], b[k]));
  }
  return false;
}

/** Every schema keyword must be known; walks the whole schema once up front. */
export function assertSupportedKeywords(schema: unknown, path = "#"): void {
  if (typeof schema === "boolean") return;
  if (!isObject(schema)) throw new UnsupportedKeywordError(`${path}: a schema must be an object or boolean`);
  for (const [k, v] of Object.entries(schema)) {
    if (ANNOTATIONS.has(k) || k === "const" || k === "enum" || k === "required" || k === "dependentRequired") continue;
    if (!ASSERTIONS.has(k)) throw new UnsupportedKeywordError(`${path}: unsupported keyword "${k}"`);
    if (k === "properties" || k === "$defs") for (const [name, sub] of Object.entries(v as object)) assertSupportedKeywords(sub, `${path}/${k}/${name}`);
    else if (k === "allOf") (v as unknown[]).forEach((sub, i) => assertSupportedKeywords(sub, `${path}/allOf/${i}`));
    else if (["items", "additionalProperties", "propertyNames", "not", "if", "then", "else"].includes(k)) assertSupportedKeywords(v, `${path}/${k}`);
  }
}

export function validate(root: Schema, value: unknown): string[] {
  assertSupportedKeywords(root);
  const errors: string[] = [];

  const resolve = (ref: string): Schema => {
    const m = /^#\/\$defs\/([A-Za-z0-9_]+)$/.exec(ref);
    const defs = isObject(root) ? root["$defs"] : undefined;
    const target = m !== null && isObject(defs) ? defs[m[1] ?? ""] : undefined;
    if (target === undefined) throw new UnsupportedKeywordError(`unresolvable $ref ${ref}`);
    return target as Schema;
  };

  const check = (schema: Schema, v: unknown, at: string, out: string[]): void => {
    if (schema === true) return;
    if (schema === false) {
      out.push(`${at}: false schema`);
      return;
    }
    const s = schema;
    if (typeof s["$ref"] === "string") check(resolve(s["$ref"]), v, at, out);
    if (s["type"] !== undefined) {
      const types = Array.isArray(s["type"]) ? (s["type"] as string[]) : [s["type"] as string];
      const t = typeOf(v);
      if (!types.some((want) => want === t || (want === "number" && t === "integer"))) out.push(`${at}: expected ${types.join("|")}, got ${t}`);
    }
    if (Object.hasOwn(s, "const") && !deepEqual(v, s["const"])) out.push(`${at}: must equal ${JSON.stringify(s["const"])}`);
    if (Array.isArray(s["enum"]) && !s["enum"].some((e) => deepEqual(v, e))) out.push(`${at}: not in enum`);
    if (typeof v === "string") {
      const len = [...v].length;
      if (typeof s["minLength"] === "number" && len < s["minLength"]) out.push(`${at}: shorter than ${s["minLength"]}`);
      if (typeof s["maxLength"] === "number" && len > s["maxLength"]) out.push(`${at}: longer than ${s["maxLength"]}`);
      if (typeof s["pattern"] === "string" && !new RegExp(s["pattern"], "u").test(v)) out.push(`${at}: does not match ${s["pattern"]}`);
    }
    if (typeof v === "number") {
      if (typeof s["minimum"] === "number" && v < s["minimum"]) out.push(`${at}: below ${s["minimum"]}`);
      if (typeof s["maximum"] === "number" && v > s["maximum"]) out.push(`${at}: above ${s["maximum"]}`);
    }
    if (Array.isArray(v)) {
      if (typeof s["minItems"] === "number" && v.length < s["minItems"]) out.push(`${at}: fewer than ${s["minItems"]} items`);
      if (typeof s["maxItems"] === "number" && v.length > s["maxItems"]) out.push(`${at}: more than ${s["maxItems"]} items`);
      if (s["items"] !== undefined) v.forEach((item, i) => check(s["items"] as Schema, item, `${at}[${i}]`, out));
    }
    if (isObject(v)) {
      const props = isObject(s["properties"]) ? s["properties"] : {};
      if (Array.isArray(s["required"])) for (const r of s["required"] as string[]) if (!Object.hasOwn(v, r)) out.push(`${at}: missing ${r}`);
      if (isObject(s["dependentRequired"])) {
        for (const [k, deps] of Object.entries(s["dependentRequired"])) {
          if (Object.hasOwn(v, k)) for (const d of deps as string[]) if (!Object.hasOwn(v, d)) out.push(`${at}: ${k} requires ${d}`);
        }
      }
      for (const [k, item] of Object.entries(v)) {
        if (s["propertyNames"] !== undefined) check(s["propertyNames"] as Schema, k, `${at}{${k}}`, out);
        if (Object.hasOwn(props, k)) check(props[k] as Schema, item, `${at}.${k}`, out);
        else if (s["additionalProperties"] !== undefined) check(s["additionalProperties"] as Schema, item, `${at}.${k}`, out);
      }
    }
    if (Array.isArray(s["allOf"])) for (const sub of s["allOf"] as Schema[]) check(sub, v, at, out);
    if (s["not"] !== undefined) {
      const inner: string[] = [];
      check(s["not"] as Schema, v, at, inner);
      if (inner.length === 0) out.push(`${at}: must not match the "not" schema`);
    }
    if (s["if"] !== undefined) {
      const cond: string[] = [];
      check(s["if"] as Schema, v, at, cond);
      const branch = cond.length === 0 ? s["then"] : s["else"];
      if (branch !== undefined) check(branch as Schema, v, at, out);
    }
  };

  check(root, value, "$", errors);
  return errors;
}
