/**
 * ActionReceipt v1 contract: the open spec (docs/action-receipt-spec.md), the
 * JSON Schema (schemas/action-receipt-v1.schema.json), the reference verifier
 * and REAL receipts emitted by the gateway must agree, so none can drift.
 *
 * - every field of every real receipt is described by the schema and the spec;
 * - "JSON Schema + semantic rules S1-S5" accepts exactly what the reference
 *   verifier accepts (differential test over thousands of mutations);
 * - an independent verifier written from the spec with node:crypto only
 *   verifies real receipts and the published test vector;
 * - malformed, tampered, missing-field and unknown-version receipts fail closed.
 */
import { createHash, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import type { z } from "zod";
import { generateSigningKeyPair, loadPublicKey, signingKeyFromPem } from "../../src/audit/index.js";
import { CompensationPlanSchema } from "../../src/accountability/types.js";
import { TaintSourceSchema } from "../../src/ifc/session.js";
import * as receipts from "../../src/receipts/index.js";
import { ActionReceiptSchema, RECEIPT_DOMAIN, RECEIPT_VERSION, ReceiptApprovalSchema, ReceiptDelegationSchema, verifyActionReceipt } from "../../src/receipts/index.js";
import { canonicalJson } from "../../src/utils/canonical.js";
import * as verifyPackage from "../../src/verify/index.js";
import { ARG_SECRET, emitRealReceipts, type EmittedReceipt } from "./emit-real-receipts.js";
import { assertSupportedKeywords, validate } from "./json-schema-lite.js";

type Json = Record<string, unknown>;

const REPO_ROOT = resolve(import.meta.dirname, "../..");

const SCHEMA = JSON.parse(readFileSync(join(REPO_ROOT, "schemas", "action-receipt-v1.schema.json"), "utf8")) as Json;
const SPEC = readFileSync(join(REPO_ROOT, "docs", "action-receipt-spec.md"), "utf8").replace(/\r\n/g, "\n");
const FAILURE_CODES = ["INVALID_RECEIPT", "INVALID_KEY", "KEY_MISMATCH", "BAD_SIGNATURE", "ARGS_MISMATCH", "RESULT_MISMATCH"] as const;
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;
const props = (s: unknown): Json => ((s as Json)["properties"] ?? {}) as Json;
const def = (name: string): Json => ((SCHEMA["$defs"] as Json)[name] ?? {}) as Json;

// ---------------------------------------------------------------------------
// An independent verifier, written from docs/action-receipt-spec.md §8 with
// node:crypto only (no GateZero code): what a Python/Go/Rust port would do.
// ---------------------------------------------------------------------------

/** RFC 8785 for JSON data (spec §5): sorted keys (UTF-16 order), compact, JSON.stringify scalars. */
function jcs(v: unknown): string {
  if (v === null || typeof v === "boolean" || typeof v === "number" || typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(jcs).join(",")}]`;
  const o = v as Json;
  return `{${Object.keys(o)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${jcs(o[k])}`)
    .join(",")}}`;
}
const sha256 = (s: string | Buffer): string => createHash("sha256").update(s).digest("hex");

/** Spec §4.2: the rules JSON Schema cannot express. Only meaningful on schema-valid input. */
function semanticIssues(r: Json): string[] {
  const issues: string[] = [];
  const approval = r["approval"] as Json | undefined;
  const plan = r["compensationPlan"] as Json | undefined;
  const d = r["delegation"] as { rootPrincipal: string; subject: string; depth: number; chainPath: string[] } | undefined;
  if (approval !== undefined && approval["argsHash"] !== r["argsHash"]) issues.push("S1");
  if (r["declassifiedBy"] !== undefined && approval?.["approverId"] !== r["declassifiedBy"]) issues.push("S2");
  if (plan !== undefined && plan["server"] !== r["server"]) issues.push("S3");
  if (plan !== undefined && sha256(jcs(plan["arguments"])) !== plan["argumentsHash"]) issues.push("S4");
  if (d !== undefined && (d.chainPath[0] !== d.rootPrincipal || d.chainPath[d.chainPath.length - 1] !== d.subject || d.chainPath.length !== d.depth + 2)) issues.push("S5");
  return issues;
}

type Verdict = { ok: true } | { ok: false; code: (typeof FAILURE_CODES)[number]; why: string };

function independentVerify(text: string, publicKeyPem: string, expectedArgs?: unknown): Verdict {
  let r: unknown;
  try {
    r = JSON.parse(text);
  } catch {
    return { ok: false, code: "INVALID_RECEIPT", why: "not JSON" };
  }
  if (typeof r !== "object" || r === null || Array.isArray(r)) return { ok: false, code: "INVALID_RECEIPT", why: "not an object" };
  const receipt = r as Json;
  if (receipt["receiptVersion"] !== "1.0") return { ok: false, code: "INVALID_RECEIPT", why: "version" };
  const errors = validate(SCHEMA, receipt);
  if (errors.length > 0) return { ok: false, code: "INVALID_RECEIPT", why: errors.join("; ") };
  const sem = semanticIssues(receipt);
  if (sem.length > 0) return { ok: false, code: "INVALID_RECEIPT", why: sem.join(",") };
  let key: KeyObject;
  try {
    if (/PRIVATE KEY/.test(publicKeyPem)) throw new Error("private");
    key = createPublicKey({ key: publicKeyPem, format: "pem" });
    if (key.asymmetricKeyType !== "ed25519") throw new Error("not ed25519");
  } catch {
    return { ok: false, code: "INVALID_KEY", why: "key" };
  }
  const spki = key.export({ type: "spki", format: "der" });
  if (sha256(spki).slice(0, 16) !== receipt["keyId"]) return { ok: false, code: "KEY_MISMATCH", why: "keyId" };
  const sigText = receipt["signature"] as string;
  const sig = Buffer.from(sigText, "base64url");
  const { signature: _omit, ...unsigned } = receipt;
  if (sig.length !== 64 || sig.toString("base64url") !== sigText || !verify(null, Buffer.from(RECEIPT_DOMAIN_FROM_SPEC + jcs(unsigned), "utf8"), key, sig)) {
    return { ok: false, code: "BAD_SIGNATURE", why: "signature" };
  }
  if (expectedArgs !== undefined && sha256(jcs(expectedArgs)) !== receipt["argsHash"]) return { ok: false, code: "ARGS_MISMATCH", why: "args" };
  return { ok: true };
}

/** The domain string, taken from the spec's header table (not from the code). */
const RECEIPT_DOMAIN_FROM_SPEC = (() => {
  const m = /\| \*\*Signature domain\*\* \| `([^`]+)` \|/.exec(SPEC);
  return (m?.[1] ?? "").replace(/\\n/g, "\n");
})();

/** Sign an arbitrary body exactly like the gateway would (for "valid signature, invalid receipt" cases). */
function resign(body: Json, privateKeyPem: string, domain = RECEIPT_DOMAIN): Json {
  const { signature: _omit, ...unsigned } = body;
  const sig = sign(null, Buffer.from(domain + jcs(unsigned), "utf8"), privateKeyPem).toString("base64url");
  return { ...unsigned, signature: sig };
}

// ---------------------------------------------------------------------------

const keys = generateSigningKeyPair();
const otherKeys = generateSigningKeyPair();
let emitted: EmittedReceipt[] = [];
const parsed = (e: EmittedReceipt): Json => JSON.parse(e.json) as Json;
const byName = (prefix: string): EmittedReceipt => {
  const e = emitted.find((x) => x.name.startsWith(prefix));
  if (e === undefined) throw new Error(`no emitted receipt ${prefix}`);
  return e;
};

beforeAll(async () => {
  emitted = await emitRealReceipts(signingKeyFromPem(keys.privateKeyPem));
}, 60_000);

describe("spec, schema and code are in sync", () => {
  it("the schema is draft 2020-12 and uses only keywords the contract validator implements", () => {
    expect(SCHEMA["$schema"]).toBe("https://json-schema.org/draft/2020-12/schema");
    expect(() => assertSupportedKeywords(SCHEMA)).not.toThrow();
    expect(() => validate({ ...SCHEMA, format: "date-time" }, {})).toThrow(/unsupported keyword "format"/);
  });

  it("schema members (top level and nested) are exactly the reference schema's members", () => {
    const keysOf = (s: z.ZodType): string[] => {
      const inner = (s as unknown as { unwrap?: () => z.ZodType }).unwrap?.() ?? s;
      return Object.keys((inner as unknown as { shape: object }).shape).sort();
    };
    const shape = ActionReceiptSchema.shape;
    expect(Object.keys(props(SCHEMA)).sort()).toEqual(Object.keys(shape).sort());
    const required = Object.entries(shape)
      .filter(([, s]) => !s.safeParse(undefined).success)
      .map(([k]) => k)
      .sort();
    expect([...(SCHEMA["required"] as string[])].sort()).toEqual(required);
    expect(Object.keys(props(def("approval"))).sort()).toEqual(keysOf(ReceiptApprovalSchema));
    expect(Object.keys(props(def("delegation"))).sort()).toEqual(keysOf(ReceiptDelegationSchema));
    expect(Object.keys(props(def("spend"))).sort()).toEqual(keysOf(shape.spend));
    expect(Object.keys(props(def("accountability"))).sort()).toEqual(keysOf(shape.accountability));
    expect(Object.keys(props(def("compensationPlan"))).sort()).toEqual(keysOf(CompensationPlanSchema));
    expect(Object.keys(props(def("taintSource"))).sort()).toEqual(keysOf(TaintSourceSchema));
  });

  it("the spec's field table lists every member with the schema's required flags", () => {
    const section = SPEC.split("### 3.1 Top-level fields")[1]?.split("\n### ")[0] ?? "";
    const rows = [...section.matchAll(/^\| `(\w+)` \| .+? \| (yes|no|conditional) \|/gm)].map((m) => ({ field: m[1] ?? "", req: m[2] }));
    expect(rows.map((r) => r.field).sort()).toEqual(Object.keys(props(SCHEMA)).sort());
    expect(rows.filter((r) => r.req === "yes").map((r) => r.field).sort()).toEqual([...(SCHEMA["required"] as string[])].sort());
  });

  it("the spec states the code's version, signature domain and failure codes", () => {
    expect(RECEIPT_DOMAIN_FROM_SPEC).toBe(RECEIPT_DOMAIN);
    expect(SPEC).toContain(`receiptVersion: "${RECEIPT_VERSION}"`);
    expect((props(SCHEMA)["receiptVersion"] as Json)["const"]).toBe(RECEIPT_VERSION);
    for (const code of FAILURE_CODES) expect(SPEC).toContain(`\`${code}\``);
  });

  it("gatezero-core/verify exports the reference receipt verifier (same bindings as the package root)", () => {
    expect(verifyPackage.verifyActionReceipt).toBe(receipts.verifyActionReceipt);
    expect(verifyPackage.ActionReceiptSchema).toBe(receipts.ActionReceiptSchema);
    expect(verifyPackage.receiptHash).toBe(receipts.receiptHash);
    expect(verifyPackage.resultForReceipt).toBe(receipts.resultForReceipt);
    expect(verifyPackage.RECEIPT_DOMAIN).toBe(RECEIPT_DOMAIN);
  });
});

describe("real emitted receipts conform", () => {
  it("together exercise every member the schema defines", () => {
    const seen = new Set(emitted.flatMap((e) => Object.keys(parsed(e))));
    expect([...seen].sort()).toEqual(Object.keys(props(SCHEMA)).sort());
  });

  it("each validates against the JSON Schema, passes S1-S5 and verifies with the reference AND the independent verifier", () => {
    expect(emitted.length).toBe(6);
    for (const e of emitted) {
      const r = parsed(e);
      expect(validate(SCHEMA, r), e.name).toEqual([]);
      expect(semanticIssues(r), e.name).toEqual([]);
      expect(verifyActionReceipt(r, { publicKeyPem: keys.publicKeyPem, expectedArgs: e.args, expectedResult: e.result }), e.name).toMatchObject({ ok: true });
      expect(verifyPackage.verifyActionReceipt(r, { publicKeyPem: keys.publicKeyPem }).ok, e.name).toBe(true);
      expect(independentVerify(e.json, keys.publicKeyPem, e.args), e.name).toEqual({ ok: true });
      const { signature: _s, ...unsigned } = r;
      expect(jcs(unsigned)).toBe(canonicalJson(unsigned));
    }
  });

  it("contain digests, not raw arguments, results or secrets (compensation-plan values are the documented exception)", () => {
    const all = emitted.map((e) => e.json).join("\n");
    for (const raw of [ARG_SECRET, "acct_1", "cus_9", "Rotate keys", "Summarize thread", "attacker", "folder-7731", "charged"]) expect(all).not.toContain(raw);
    const plan = parsed(byName("spend"))["compensationPlan"] as Json;
    expect(plan["arguments"]).toEqual({ amount: 4000, charge_id: "ch_1" });
  });

  it("keyId = first 16 hex of sha256(SPKI DER); a raw 32-byte key + the documented prefix gives the same SPKI", () => {
    const der = loadPublicKey(keys.publicKeyPem).publicKey.export({ type: "spki", format: "der" });
    expect(der.subarray(0, 12).equals(SPKI_ED25519_PREFIX)).toBe(true);
    expect(der.length).toBe(44);
    const rebuilt = Buffer.concat([SPKI_ED25519_PREFIX, der.subarray(12)]);
    expect(sha256(rebuilt).slice(0, 16)).toBe(keys.keyId);
    expect(emitted.every((e) => parsed(e)["keyId"] === keys.keyId)).toBe(true);
  });
});

describe("the published test vector (spec §11)", () => {
  const vector = JSON.parse(/## 11\. Test vector[\s\S]*?```json\n([\s\S]*?)```/.exec(SPEC)?.[1] ?? "null") as {
    publicKeyPem: string;
    receipt: Json;
    arguments: Json;
    result: Json;
    signingInputSha256: string;
  };

  it("verifies with the reference and the independent verifier, and its hashes reproduce", () => {
    const { signature: _s, ...unsigned } = vector.receipt;
    expect(sha256(RECEIPT_DOMAIN + jcs(unsigned))).toBe(vector.signingInputSha256);
    expect(sha256(jcs(vector.arguments))).toBe(vector.receipt["argsHash"]);
    expect(sha256(jcs(vector.result))).toBe(vector.receipt["resultHash"]);
    expect(verifyActionReceipt(vector.receipt, { publicKeyPem: vector.publicKeyPem, expectedArgs: vector.arguments, expectedResult: vector.result })).toMatchObject({ ok: true });
    expect(independentVerify(JSON.stringify(vector.receipt), vector.publicKeyPem, vector.arguments)).toEqual({ ok: true });
    expect(validate(SCHEMA, vector.receipt)).toEqual([]);
  });

  it("any single changed character fails", () => {
    const text = JSON.stringify(vector.receipt);
    for (const field of ["argsHash", "tool", "issuedAt", "keyId", "signature"]) {
      const value = String(vector.receipt[field]);
      const flipped = value.slice(0, -1) + (value.endsWith("a") ? "b" : "a");
      const bad = text.replace(JSON.stringify(value), JSON.stringify(flipped));
      expect(independentVerify(bad, vector.publicKeyPem).ok, field).toBe(false);
      expect(verifyActionReceipt(JSON.parse(bad), { publicKeyPem: vector.publicKeyPem }).ok, field).toBe(false);
    }
  });
});

describe("fail-closed rejection", () => {
  const both = (value: unknown, pem = keys.publicKeyPem) => ({
    reference: verifyActionReceipt(value, { publicKeyPem: pem }),
    independent: independentVerify(JSON.stringify(value) ?? "", pem),
  });
  const expectCode = (value: unknown, code: (typeof FAILURE_CODES)[number], label: string, pem = keys.publicKeyPem) => {
    const { reference, independent } = both(value, pem);
    expect(reference, label).toMatchObject({ ok: false, code });
    expect(independent, label).toMatchObject({ ok: false, code });
  };

  it("malformed input: never throws, always INVALID_RECEIPT", () => {
    for (const value of [null, undefined, 0, 42, "receipt", true, [], {}, [parsed(emitted[0] as EmittedReceipt)]]) {
      expect(() => verifyActionReceipt(value, { publicKeyPem: keys.publicKeyPem })).not.toThrow();
      expect(verifyActionReceipt(value, { publicKeyPem: keys.publicKeyPem })).toMatchObject({ ok: false, code: "INVALID_RECEIPT" });
      if (value !== undefined) expect(validate(SCHEMA, value).length).toBeGreaterThan(0);
    }
    const text = (emitted[0] as EmittedReceipt).json;
    for (const bad of ["", "{", "nope", text.slice(0, -1), `${text}x`]) expect(independentVerify(bad, keys.publicKeyPem)).toMatchObject({ ok: false, code: "INVALID_RECEIPT" });
  });

  it("missing required field: every one of them is rejected", () => {
    for (const e of emitted) {
      for (const field of SCHEMA["required"] as string[]) {
        const r = parsed(e);
        delete r[field];
        expect(validate(SCHEMA, r).join(), `${e.name} -${field}`).toMatch(new RegExp(`missing ${field}`));
        expectCode(r, "INVALID_RECEIPT", `${e.name} -${field}`);
      }
    }
  });

  it("unknown version is rejected even with a VALID signature over it", () => {
    for (const version of ["1.1", "2.0", "1", "v1", "", 1, 1.0, null]) {
      const r = resign({ ...parsed(byName("spend")), receiptVersion: version }, keys.privateKeyPem);
      expectCode(r, "INVALID_RECEIPT", `receiptVersion ${JSON.stringify(version)}`);
    }
  });

  it("unknown members (top level or nested) are rejected even with a valid signature", () => {
    const base = parsed(byName("declassified"));
    const cases: Json[] = [
      { ...base, extra: 1 },
      { ...base, approval: { ...(base["approval"] as Json), note: "x" } },
      { ...base, taintSources: [{ ...((base["taintSources"] as Json[])[0] as Json), content: "x" }] },
      { ...base, signature: undefined, sig: base["signature"] },
    ];
    for (const r of cases) expectCode(resign(r, keys.privateKeyPem), "INVALID_RECEIPT", JSON.stringify(Object.keys(r)));
  });

  it("tampering with any signed value -> BAD_SIGNATURE (the schema alone cannot catch it)", () => {
    const flipHex = (h: string): string => (h.startsWith("0") ? `1${h.slice(1)}` : `0${h.slice(1)}`);
    const tampers: [string, (r: Json) => void][] = [
      ["allow + delegation", (r) => (r["tool"] = "get_secrets")],
      ["allow + delegation", (r) => (r["argsHash"] = flipHex(r["argsHash"] as string))],
      ["allow + delegation", (r) => (r["resultHash"] = flipHex(r["resultHash"] as string))],
      ["allow + delegation", (r) => (r["isError"] = true)],
      ["allow + delegation", (r) => (r["policyHash"] = flipHex(r["policyHash"] as string))],
      ["allow + delegation", (r) => (r["matchedRuleId"] = "other-rule")],
      ["allow + delegation", (r) => (r["issuedAt"] = "2030-01-01T00:00:00.000Z")],
      ["allow + delegation", (r) => (r["auditSeq"] = (r["auditSeq"] as number) + 1)],
      ["allow + delegation", (r) => (r["auditEntryHash"] = flipHex(r["auditEntryHash"] as string))],
      ["allow + delegation", (r) => (r["receiptId"] = "00000000-0000-4000-8000-000000000000")],
      ["allow + delegation", (r) => (r["reversibility"] = "reversible")],
      ["allow + delegation", (r) => delete r["reversibility"]],
      ["allow + delegation", (r) => delete r["delegation"]],
      ["allow + delegation", (r) => ((r["delegation"] as Json)["rootPrincipal"] = "user:mallory")],
      ["spend", (r) => ((r["spend"] as Json)["amountMinor"] = 1)],
      ["spend", (r) => ((r["accountability"] as Json)["owner"] = "nobody")],
      ["spend", (r) => delete r["accountability"]],
      ["spend", (r) => ((r["compensationPlan"] as Json)["expiresAt"] = "2099-01-01T00:00:00.000Z")],
      ["human approval", (r) => ((r["approval"] as Json)["approverId"] = "mallory")],
      ["untrusted", (r) => ((r["taintSources"] as Json[])[0] as Json)["labels"] = []],
      ["declassified", (r) => ((r["approval"] as Json)["approvedAt"] = "2026-01-01T00:00:00.000Z")],
    ];
    for (const [name, mutate] of tampers) {
      const r = parsed(byName(name));
      const before = JSON.stringify(r);
      mutate(r);
      expect(JSON.stringify(r), name).not.toBe(before);
      const label = `${name}: ${mutate.toString()}`;
      if (validate(SCHEMA, r).length === 0 && semanticIssues(r).length === 0) expectCode(r, "BAD_SIGNATURE", label);
      else expectCode(r, "INVALID_RECEIPT", label);
    }
    // e.g. delegation.rootPrincipal: caught by S5 before the signature is even checked. Fail closed either way.
  });

  it("signature encoding, key and domain errors map to the documented codes", () => {
    const base = parsed(byName("spend"));
    const sig = base["signature"] as string;
    // Same 64 bytes, different (non-canonical) final base64url character.
    const last = sig.slice(-1);
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const twin = [...alphabet].find((c) => c !== last && (alphabet.indexOf(c) & 0b110000) === (alphabet.indexOf(last) & 0b110000)) ?? last;
    const noncanonical = { ...base, signature: sig.slice(0, -1) + twin };
    expect(Buffer.from(noncanonical.signature, "base64url").equals(Buffer.from(sig, "base64url"))).toBe(true);
    expectCode(noncanonical, "BAD_SIGNATURE", "non-canonical base64url");
    expectCode({ ...base, signature: parsed(byName("human approval"))["signature"] }, "BAD_SIGNATURE", "another receipt's signature");
    expectCode(resign(base, keys.privateKeyPem, ""), "BAD_SIGNATURE", "signed without the domain prefix");
    expectCode(resign(base, keys.privateKeyPem, "gatezero/audit-entry/v1\n"), "BAD_SIGNATURE", "signed for the audit-entry domain");
    expectCode(base, "KEY_MISMATCH", "verified with another key", otherKeys.publicKeyPem);
    expectCode({ ...base, keyId: otherKeys.keyId }, "BAD_SIGNATURE", "keyId relabelled to the other key", otherKeys.publicKeyPem);
    expectCode(base, "INVALID_KEY", "private key passed as public key", keys.privateKeyPem);
    const p256 = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ type: "spki", format: "pem" }).toString();
    expectCode(base, "INVALID_KEY", "non-Ed25519 key", p256);
  });

  it("argument and result mismatches", () => {
    const e = byName("spend");
    const r = parsed(e);
    expect(verifyActionReceipt(r, { publicKeyPem: keys.publicKeyPem, expectedArgs: { ...e.args, amount: 4001 } })).toMatchObject({ ok: false, code: "ARGS_MISMATCH" });
    expect(independentVerify(e.json, keys.publicKeyPem, { ...e.args, amount: 4001 })).toMatchObject({ ok: false, code: "ARGS_MISMATCH" });
    expect(verifyActionReceipt(r, { publicKeyPem: keys.publicKeyPem, expectedResult: { content: [{ type: "text", text: "refunded" }] } })).toMatchObject({ ok: false, code: "RESULT_MISMATCH" });
  });
});

describe("JSON Schema + S1-S5 accept exactly what the reference verifier accepts (differential)", () => {
  const PROBES: unknown[] = [null, 0, -1, 1, 16, 17, 1.5, 2 ** 53, "", "x", "A".repeat(300), "😀".repeat(64), "😀".repeat(65), "AB".repeat(32), ...[15, 16, 17, 31, 32, 33, 63, 64, 65].map((n) => "a".repeat(n)), ...[85, 86, 87].map((n) => "A".repeat(n)), true, false, [], {}, ["x"], { x: 1 }];

  type Path = (string | number)[];
  function paths(v: unknown, at: Path = []): Path[] {
    if (Array.isArray(v)) return v.length > 0 ? [at, ...paths(v[0], [...at, 0])] : [at];
    if (typeof v === "object" && v !== null) return [at, ...Object.entries(v).flatMap(([k, x]) => paths(x, [...at, k]))];
    return [at];
  }
  function edit(root: Json, path: Path, op: { set: unknown } | "delete"): Json {
    const copy = clone(root);
    let node: unknown = copy;
    for (const key of path.slice(0, -1)) node = (node as Record<string | number, unknown>)[key];
    const last = path[path.length - 1] as string | number;
    if (op === "delete") {
      if (Array.isArray(node)) node.splice(last as number, 1);
      else delete (node as Json)[last as string];
    } else (node as Record<string | number, unknown>)[last] = op.set;
    return copy;
  }

  /** The schema node that describes the value at `p` ($ref resolved). */
  function schemaAt(p: Path): Json | undefined {
    const deref = (n: Json | undefined): Json | undefined => {
      const ref = n?.["$ref"];
      return typeof ref === "string" ? deref(def(ref.replace("#/$defs/", ""))) : n;
    };
    let node: Json | undefined = deref(SCHEMA);
    for (const key of p) {
      if (node === undefined) return undefined;
      node = deref(typeof key === "number" ? (node["items"] as Json | undefined) : (props(node)[key] as Json | undefined));
    }
    return node;
  }
  /** Values exactly at, and one past, each length / range / count limit of the schema node. */
  function boundaryProbes(node: Json | undefined, current: unknown): unknown[] {
    if (node === undefined) return [];
    const out: unknown[] = [];
    const len = (n: unknown) => (typeof n === "number" ? [n - 1, n, n + 1].filter((x) => x >= 0) : []);
    for (const n of [...len(node["maxLength"]), ...len(node["minLength"])]) out.push("a".repeat(n), "😀".repeat(n));
    for (const k of ["minimum", "maximum"]) if (typeof node[k] === "number") out.push((node[k] as number) - 1, node[k], (node[k] as number) + 1);
    if (Array.isArray(current) && current.length > 0) for (const n of [...len(node["maxItems"]), ...len(node["minItems"])]) out.push(Array.from({ length: n }, () => current[0]));
    return out;
  }

  function* mutations(r: Json): Generator<[string, Json]> {
    for (const path of paths(r)) {
      if (path.length === 0) continue;
      const name = path.join(".");
      yield [`-${name}`, edit(r, path, "delete")];
      for (const p of [...PROBES, ...boundaryProbes(schemaAt(path), getAt(r, path))]) yield [`${name}=${JSON.stringify(p).slice(0, 20)}`, edit(r, path, { set: p })];
    }
    for (const p of paths(r)) {
      const node = getAt(r, p);
      if (typeof node === "object" && node !== null && !Array.isArray(node)) yield [`+${p.join(".") || "(root)"}.unknownMember`, edit(r, [...p, "unknownMember"], { set: 1 })];
    }
    // Targeted conditionals (C1-C5) and semantic rules (S1-S5).
    yield ["C1 effect=require_approval w/o approval", { ...r, effect: "require_approval", approval: undefined }];
    yield ["C2 allow + approval", { ...r, effect: "allow" }];
    yield ["C3 untrusted w/o sources", { ...r, integrity: "untrusted", taintSources: [] }];
    yield ["C3 trusted with sources", { ...r, integrity: "trusted" }];
    yield ["C4 declassified w/o approval", { ...r, declassifiedBy: "alice", approval: undefined }];
    yield ["C5 plan on error", { ...r, isError: true }];
    yield ["C5 plan not compensable", { ...r, reversibility: "irreversible" }];
    yield ["S1", r["approval"] !== undefined ? { ...r, approval: { ...(r["approval"] as Json), argsHash: "0".repeat(64) } } : r];
    yield ["S2", r["declassifiedBy"] !== undefined ? { ...r, declassifiedBy: "mallory" } : r];
    yield ["S3", r["compensationPlan"] !== undefined ? { ...r, compensationPlan: { ...(r["compensationPlan"] as Json), server: "other" } } : r];
    yield ["S4", r["compensationPlan"] !== undefined ? { ...r, compensationPlan: { ...(r["compensationPlan"] as Json), arguments: { amount: 1 } } } : r];
    yield ["S5", r["delegation"] !== undefined ? { ...r, delegation: { ...(r["delegation"] as Json), depth: 0 } } : r];
  }
  function getAt(root: unknown, p: Path): unknown {
    return p.reduce<unknown>((node, key) => (node as Record<string | number, unknown> | undefined)?.[key], root);
  }

  it("agree on every mutation of every real receipt, and every rule is exercised", () => {
    let total = 0;
    const disagreements: string[] = [];
    const firedSemantic = new Set<string>();
    const firedStructural = new Set<string>();
    for (const e of emitted) {
      for (const [name, raw] of mutations(parsed(e))) {
        const m = clone(raw); // drops `undefined` members, exactly like the wire
        total++;
        const referenceOk = ActionReceiptSchema.safeParse(m).success;
        const schemaOk = validate(SCHEMA, m).length === 0;
        const sem = schemaOk ? semanticIssues(m) : [];
        if (referenceOk !== (schemaOk && sem.length === 0)) disagreements.push(`${e.name}: ${name} (reference ${String(referenceOk)}, schema ${String(schemaOk)}, semantic ${sem.join(",")})`);
        for (const s of sem) firedSemantic.add(s);
        if (!schemaOk && /^C\d/.test(name)) firedStructural.add(name.slice(0, 2));
      }
    }
    expect(disagreements).toEqual([]);
    expect(total).toBeGreaterThan(2000);
    expect([...firedSemantic].sort()).toEqual(["S1", "S2", "S3", "S4", "S5"]);
    expect([...firedStructural].sort()).toEqual(["C1", "C2", "C3", "C4", "C5"]);
  });
});
