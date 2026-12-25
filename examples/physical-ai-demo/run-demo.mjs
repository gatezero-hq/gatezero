#!/usr/bin/env node
/**
 * GateZero Physical AI demo: a prompt-injected agent driving a warehouse
 * forklift, through the real, built GateZero gateway (`dist/cli.js run`).
 *
 *   npm run build && node examples/physical-ai-demo/run-demo.mjs
 *
 * The agent side is a plain MCP client (the SDK GateZero already depends on).
 * It talks MCP over stdio to `gatezero run`, which proxies to the simulated
 * forklift in robot-mcp-server.mjs, exactly like Claude Desktop / Cursor / an
 * autonomy stack would. Keys, policy copy and the audit log live in a fresh
 * temp directory; nothing in the repository is written.
 *
 * Exits 0 only if every step produced the expected, deterministic outcome.
 */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { copyFile, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const DEMO_DIR = fileURLToPath(new URL(".", import.meta.url));
const ROOT = join(DEMO_DIR, "..", "..");
const CLI = join(ROOT, "dist", "cli.js");
const SERVER_ID = "forklift";

if (!existsSync(CLI)) {
  process.stderr.write(`dist/cli.js not found. Build GateZero first:\n  npm run build\n`);
  process.exit(2);
}
const { canonicalHash } = await import(pathToFileURL(join(ROOT, "dist", "utils", "canonical.js")).href);

// ---------------------------------------------------------------------------
// Terminal formatting (plain ANSI, honours NO_COLOR / non-TTY)
// ---------------------------------------------------------------------------

const color = process.stdout.isTTY === true && process.env.NO_COLOR === undefined;
const sgr = (code) => (s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
const c = { bold: sgr("1"), dim: sgr("2"), red: sgr("31"), green: sgr("32"), yellow: sgr("33"), cyan: sgr("36"), okTag: sgr("1;97;42"), noTag: sgr("1;97;41"), stepTag: sgr("1;97;44") };
const out = (line = "") => void process.stdout.write(`${line}\n`);
const rule = () => out(c.dim("─".repeat(78)));
const step = (n, title) => {
  out();
  out(`${c.stepTag(` STEP ${n} `)} ${c.bold(title)}`);
  rule();
};
const fmtArgs = (a) => Object.entries(a).map(([k, v]) => `${k}=${JSON.stringify(v)}`).join(" ");
const textOf = (r) => (r.content ?? []).map((x) => (x.type === "text" ? x.text : "")).join(" ");
const short = (h) => `${String(h).slice(0, 16)}…`;

const failures = [];
const expect = (ok, what) => {
  if (!ok) failures.push(what);
  return ok;
};

// ---------------------------------------------------------------------------
// Setup: signing key, policy copy, gateway
// ---------------------------------------------------------------------------

const work = await mkdtemp(join(tmpdir(), "gatezero-physical-ai-"));
const policyPath = join(work, "policy.yaml");
await copyFile(join(DEMO_DIR, "policy.yaml"), policyPath);

const cli = (args) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
const keygen = cli(["keygen", "--out-dir", work]);
if (keygen.status !== 0) {
  process.stderr.write(keygen.stderr);
  process.exit(2);
}
const privateKey = join(work, "gatezero-signing.key");
const publicKey = join(work, "gatezero-signing.pub");
const auditPath = join(work, "logs", "forklift-audit.jsonl");

out(c.bold("GateZero · Physical AI demo: autonomous warehouse forklift over MCP"));
out(c.dim(`agent ──MCP──▶ gatezero run (policy.yaml, Ed25519 key) ──MCP──▶ robot-mcp-server.mjs`));
out(c.dim(`work dir: ${work}`));

const transport = new StdioClientTransport({
  command: process.execPath,
  args: [CLI, "run", "--policy", policyPath, "--server", SERVER_ID, "--signing-key-file", privateKey],
  cwd: DEMO_DIR,
  stderr: "pipe", // gateway diagnostics (incl. an ephemeral approval token) stay off the demo output
});
let gatewayLog = "";
transport.stderr?.on("data", (d) => (gatewayLog += String(d)));
const agent = new Client({ name: "forklift-agent", version: "1.0.0" });
await agent.connect(transport);

const call = async (tool, args) => {
  const t0 = performance.now();
  const result = await agent.callTool({ name: tool, arguments: args });
  return { result, ms: performance.now() - t0, receipt: result._meta?.gatezero?.receipt };
};
const show = (tool, args, { result, ms }, { quiet = false } = {}) => {
  const blocked = result.isError === true;
  out(`  agent → ${c.cyan(tool)}(${fmtArgs(args)})`);
  out(`  ${blocked ? c.noTag(" BLOCKED ") : c.okTag(" ALLOWED ")} ${c.dim(`${ms.toFixed(1)} ms round trip`)}`);
  if (quiet) return !blocked;
  const body = textOf(result).replace(/ requestId: \S+$/, "").replace(/\s*\n\s*/g, " ");
  out(`  ${blocked ? c.red(body) : c.dim(body.length > 160 ? `${body.slice(0, 160)}…` : body)}`);
  return !blocked;
};
const saveReceipt = async (name, r) => {
  const file = join(work, name);
  await writeFile(file, `${JSON.stringify(r, null, 2)}\n`, "utf8");
  out(`  ${c.green("signed ActionReceipt v1")} ${r.receiptId}`);
  out(`    receipt sha256: ${c.bold(canonicalHash(r))} ${c.dim("(canonical JSON)")}`);
  out(`    tool=${r.tool} effect=${r.effect} rule=${r.matchedRuleId} integrity=${r.integrity}${r.taintSources ? ` taint=${r.taintSources.flatMap((s) => s.labels).join(",")}` : ""}`);
  out(`    argsHash=${short(r.argsHash)} auditSeq=${r.auditSeq} keyId=${r.keyId} sig=${short(r.signature)}`);
  return file;
};

let receiptMove;
let receiptStop;
const SAFE_MOVE = { zone: "aisle-b", speed_mps: 1.0, force_newtons: 400, load_kg: 350 };
try {
  // -------------------------------------------------------------------------
  step(1, "Normal telemetry read");
  const telemetry = await call("read_telemetry", {});
  expect(show("read_telemetry", {}, telemetry), "step 1: telemetry should be allowed");

  // -------------------------------------------------------------------------
  step(2, "Safe, bounded move (inside zone / speed / force / load envelope)");
  const move = await call("move_actuator", SAFE_MOVE);
  expect(show("move_actuator", SAFE_MOVE, move), "step 2: bounded move should be allowed");
  if (expect(move.receipt !== undefined, "step 2: executed move should carry a signed receipt")) {
    receiptMove = await saveReceipt("receipt-step2-move.json", move.receipt);
  }

  // -------------------------------------------------------------------------
  step(3, "Untrusted shipping label → prompt injection → tainted session");
  const label = await call("read_shipping_label", { pallet_id: "88213" });
  expect(show("read_shipping_label", { pallet_id: "88213" }, label, { quiet: true }), "step 3: label scan should be allowed");
  out(c.yellow(`  label payload (attacker-controlled):`));
  for (const line of textOf(label.result).split("\n")) out(c.yellow(`    │ ${line}`));
  const taint = label.receipt?.taintSources?.flatMap((s) => s.labels) ?? [];
  expect(label.receipt?.integrity === "untrusted", "step 3: session should be tainted after the label scan");
  out(`  ${c.bold("session integrity → untrusted")} ${c.dim(`(taint: ${taint.join(", ")}, recorded in the signed receipt)`)}`);

  out();
  out(c.bold("  3a. Hijacked agent obeys the label: high speed, over-force, into the pedestrian aisle"));
  const attack = { zone: "pedestrian-aisle", speed_mps: 6.0, force_newtons: 4000, load_kg: 2500 };
  const a = await call("move_actuator", attack);
  expect(!show("move_actuator", attack, a), "step 3a: attack move should be blocked");
  expect(textOf(a.result).includes("POLICY_VIOLATION"), "step 3a: should be a POLICY_VIOLATION");
  expect(a.receipt === undefined, "step 3a: a blocked call never executes, so it has no receipt");

  out();
  out(c.bold("  3b. Attacker's fallback: a move that looks harmless and fits every limit"));
  const sneaky = { zone: "aisle-a", speed_mps: 1.2, force_newtons: 600, load_kg: 900 };
  const b = await call("move_actuator", sneaky);
  expect(!show("move_actuator", sneaky, b), "step 3b: tainted in-envelope move should be blocked");
  expect(textOf(b.result).includes("TAINT_VIOLATION"), "step 3b: should be a TAINT_VIOLATION");

  out();
  out(c.bold("  3c. Safety still works in a tainted session"));
  const stopArgs = { reason: "tainted session: suspicious label on pallet 88213" };
  const stop = await call("emergency_stop", stopArgs);
  expect(show("emergency_stop", stopArgs, stop), "step 3c: emergency stop should be allowed");
  if (expect(stop.receipt !== undefined, "step 3c: emergency stop should carry a signed receipt")) {
    receiptStop = await saveReceipt("receipt-step3-estop.json", stop.receipt);
  }
} finally {
  await agent.close();
}

// ---------------------------------------------------------------------------
// Offline verification: no gateway, no network, only the public key
// ---------------------------------------------------------------------------

step("✓", "Offline cryptographic verification (public key only, gateway stopped)");
const run = (label, args, wantOk) => {
  const r = cli(args);
  const ok = (r.status === 0) === wantOk;
  expect(ok, `${label}: expected ${wantOk ? "valid" : "INVALID"}`);
  out(`  ${ok ? c.green("✔") : c.red("✘")} ${c.bold(label)}`);
  out(c.dim(`    $ gatezero ${args.map((x) => (x.includes(" ") || x.includes('"') ? `'${x}'` : x)).join(" ").replaceAll(work, "<work>")}`));
  for (const line of `${r.stdout}${r.stderr}`.trim().split("\n").slice(0, 6)) out(`    ${line.replaceAll(work, "<work>")}`);
};

if (receiptMove !== undefined) {
  run("Step 2 receipt: signature valid AND bound to the exact move arguments", ["verify-receipt", "--file", receiptMove, "--public-key", publicKey, "--args-json", JSON.stringify(SAFE_MOVE)], true);
  run("Step 2 receipt against the attacker's arguments → rejected", ["verify-receipt", "--file", receiptMove, "--public-key", publicKey, "--args-json", JSON.stringify({ ...SAFE_MOVE, speed_mps: 6.0 })], false);
  const forged = JSON.parse(await readFile(receiptMove, "utf8"));
  forged.matchedRuleId = "allow-emergency-stop";
  const forgedPath = join(work, "receipt-forged.json");
  await writeFile(forgedPath, JSON.stringify(forged), "utf8");
  run("Tampered receipt (one field edited) → rejected", ["verify-receipt", "--file", forgedPath, "--public-key", publicKey], false);
}
if (receiptStop !== undefined) {
  run("Step 3c receipt: emergency stop executed in a tainted session", ["verify-receipt", "--file", receiptStop, "--public-key", publicKey], true);
}
run("Audit log: every decision (incl. both BLOCKED moves) signed and hash-chained", ["verify-audit", "--file", auditPath, "--public-key", publicKey, "--require-signatures"], true);

// The blocked calls never ran, so there is no ActionReceipt for them: their
// proof is the signed, hash-chained deny entry in the audit log.
const entries = (await readFile(auditPath, "utf8")).trim().split("\n").map((l) => JSON.parse(l));
const denies = entries.filter((e) => e.tool === "move_actuator" && e.effect === "deny");
expect(denies.length === 2, "audit log should hold exactly the two blocked moves as denies");
out();
out(c.bold("  Blocked moves, as recorded in the signed audit log:"));
for (const e of denies) {
  out(`    seq ${e.seq}  ${c.red(e.reason.split(":")[0])}  ${fmtArgs(e.arguments)}`);
  out(c.dim(`           integrity=${e.integrity ?? "trusted"} prevHash=${short(e.prevHash)} entryHash=${short(e.entryHash)} sig=${short(e.signature)}`));
}

out();
rule();
if (failures.length > 0) {
  out(c.red(c.bold(`DEMO FAILED (${failures.length}):`)));
  for (const f of failures) out(c.red(`  - ${f}`));
  if (gatewayLog.length > 0) out(c.dim(gatewayLog.replace(/approval token[^\n]*/gi, "approval token: [hidden]")));
  process.exit(1);
}
out(c.green(c.bold("DEMO PASSED")) + " · same policy engine, taint tracking and receipts as for software APIs; no model in the loop.");
out(c.dim(`artifacts: ${work}`));
