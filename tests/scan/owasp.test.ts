/**
 * `gatezero scan --format owasp`: the OWASP MCP Top 10 mapping covers exactly
 * the real scan finding codes, never invents findings or claims coverage it
 * does not have, never leaks secrets, and leaves default output / exit codes alone.
 */
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { main, type CliIO } from "../../src/cli.js";
import {
  OWASP_MAPPING,
  OWASP_MCP_CATEGORIES,
  buildOwaspReport,
  buildReport,
  owaspCategoriesFor,
  renderOwaspMarkdown,
  type DiscoveredConfig,
  type Finding,
  type FindingCode,
  type OwaspReport,
  type ProbeResult,
} from "../../src/scan/index.js";

const GITHUB = `ghp_${"a1B2c3D4e5".repeat(4)}`;

const RISKY = {
  mcpServers: {
    github: { command: "npx", args: ["-y", "@modelcontextprotocol/server-github"], env: { GITHUB_PERSONAL_ACCESS_TOKEN: GITHUB } },
    fetch: { command: "uvx", args: ["mcp-server-fetch"] },
    filesystem: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/"] },
  },
};
const CLEAN = { mcpServers: { gated: { command: "npx", args: ["-y", "gatezero-core@0.3.2", "run", "--policy", "p.yaml"] } } };

const dirs: string[] = [];
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
});

function captureIO(env: Record<string, string>): CliIO & { out: () => string; err: () => string } {
  let out = "";
  let err = "";
  return { stdout: { write: (s: string) => (out += s) }, stderr: { write: (s: string) => (err += s) }, env, out: () => out, err: () => err };
}

async function cli(args: string[], doc: unknown) {
  const root = await mkdtemp(join(tmpdir(), "gatezero-owasp-"));
  dirs.push(root);
  const home = join(root, "home");
  const project = join(root, "project");
  await mkdir(home, { recursive: true });
  const file = join(project, ".mcp.json");
  await mkdir(dirname(file), { recursive: true });
  await writeFile(file, JSON.stringify(doc), "utf8");
  const io = captureIO({ HOME: home, USERPROFILE: home, APPDATA: join(home, "AppData"), NO_COLOR: "1" });
  const cwd = process.cwd();
  process.chdir(project);
  try {
    const code = await main(["scan", ...args], io);
    return { code, io };
  } finally {
    process.chdir(cwd);
  }
}

const finding = (code: FindingCode, severity: Finding["severity"] = "HIGH"): Finding => ({
  code,
  severity,
  file: "/x/.mcp.json",
  servers: ["s"],
  message: `${code} message`,
  fix: "fix it",
});
const config: DiscoveredConfig = { path: "/x/.mcp.json", client: "test", servers: [] };

describe("OWASP MCP Top 10 mapping", () => {
  it("lists the ten official 2025 categories in order", () => {
    expect(OWASP_MCP_CATEGORIES.map((c) => c.id)).toEqual([
      "MCP01:2025", "MCP02:2025", "MCP03:2025", "MCP04:2025", "MCP05:2025",
      "MCP06:2025", "MCP07:2025", "MCP08:2025", "MCP09:2025", "MCP10:2025",
    ]);
  });

  it("maps every real scan finding code (and only those) to its category", () => {
    expect(Object.keys(OWASP_MAPPING).sort()).toEqual(
      ["INVALID_CONFIG", "LETHAL_TAINT_COMBO", "PLAINTEXT_SECRET_IN_CONFIG", "PROBE_FAILED", "TOOL_POISONING_DETECTED", "UNBOUNDED_PRIVILEGED_TOOL", "UNPINNED_SUPPLY_CHAIN"],
    );
    expect(owaspCategoriesFor("PLAINTEXT_SECRET_IN_CONFIG")).toEqual(["MCP01:2025"]);
    expect(owaspCategoriesFor("UNBOUNDED_PRIVILEGED_TOOL")).toEqual(["MCP02:2025"]);
    expect(owaspCategoriesFor("TOOL_POISONING_DETECTED")).toEqual(["MCP03:2025"]);
    expect(owaspCategoriesFor("UNPINNED_SUPPLY_CHAIN")).toEqual(["MCP04:2025"]);
    expect(owaspCategoriesFor("LETHAL_TAINT_COMBO")).toEqual(["MCP06:2025"]);
    expect(owaspCategoriesFor("INVALID_CONFIG")).toEqual([]);
    expect(owaspCategoriesFor("PROBE_FAILED")).toEqual([]);
  });

  it("groups findings without adding or dropping any", () => {
    const report = buildReport([config], [finding("PLAINTEXT_SECRET_IN_CONFIG", "CRITICAL"), finding("UNPINNED_SUPPLY_CHAIN"), finding("UNPINNED_SUPPLY_CHAIN", "MEDIUM"), finding("INVALID_CONFIG", "MEDIUM")]);
    const owasp = buildOwaspReport(report);
    const by = Object.fromEntries(owasp.categories.map((c) => [c.id, c]));
    expect(by["MCP01:2025"]?.counts).toEqual({ CRITICAL: 1, HIGH: 0, MEDIUM: 0 });
    expect(by["MCP04:2025"]?.counts).toEqual({ CRITICAL: 0, HIGH: 1, MEDIUM: 1 });
    expect(owasp.unmapped.map((f) => f.code)).toEqual(["INVALID_CONFIG"]);
    const mappedCount = owasp.categories.reduce((n, c) => n + c.findings.length, 0);
    expect(mappedCount + owasp.unmapped.length).toBe(report.findings.length);
    expect(owasp.summary.categoriesWithFindings).toBe(2);
  });

  it("never claims coverage for categories no check covers; MCP03 needs --probe", () => {
    const offline = buildOwaspReport(buildReport([config], []));
    const coverage = (r: OwaspReport) => Object.fromEntries(r.categories.map((c) => [c.id, c.coverage]));
    expect(coverage(offline)).toEqual({
      "MCP01:2025": "checked", "MCP02:2025": "checked", "MCP03:2025": "not_checked", "MCP04:2025": "checked", "MCP05:2025": "not_checked",
      "MCP06:2025": "checked", "MCP07:2025": "not_checked", "MCP08:2025": "not_checked", "MCP09:2025": "not_checked", "MCP10:2025": "not_checked",
    });
    const probes: ProbeResult[] = [{ file: config.path, server: "s", ok: true, tools: [] }];
    const probed = buildOwaspReport(buildReport([config], [finding("TOOL_POISONING_DETECTED", "CRITICAL")], probes));
    expect(coverage(probed)["MCP03:2025"]).toBe("checked");
    expect(probed.categories.find((c) => c.id === "MCP03:2025")?.findings).toHaveLength(1);
    expect(renderOwaspMarkdown(buildReport([config], []))).toMatch(/\| MCP05:2025 \| Command Injection & Execution \| not checked \| - \|/);
  });

  it("keeps Markdown table/list structure intact for hostile message text", () => {
    const evil: Finding = { ...finding("LETHAL_TAINT_COMBO", "CRITICAL"), message: "a | b\n# injected heading" };
    const out = renderOwaspMarkdown(buildReport([config], [evil]));
    expect(out).toContain("a \\| b # injected heading");
    expect(out).not.toMatch(/^# injected heading/m);
  });
});

describe("gatezero scan --format owasp", () => {
  it("prints a Markdown OWASP summary with masked secrets", async () => {
    const { code, io } = await cli(["--format", "owasp"], RISKY);
    expect(code).toBe(0);
    const out = io.out();
    expect(out).toMatch(/^# GateZero scan: OWASP MCP Top 10 \(2025\)/);
    expect(out).toMatch(/\| MCP01:2025 \| Token Mismanagement & Secret Exposure \| 1 CRITICAL \| PLAINTEXT_SECRET_IN_CONFIG \|/);
    expect(out).toMatch(/## MCP06:2025 Prompt Injection via Contextual Payloads/);
    expect(out).toMatch(/## MCP04:2025 Software Supply Chain Attacks/);
    expect(out).toContain("ghp_***");
    expect(out).not.toContain(GITHUB);
    expect(out).not.toContain("\u001b[");
  });

  it("--format owasp --json emits the OWASP view as JSON", async () => {
    const { code, io } = await cli(["--format", "owasp", "--json"], RISKY);
    expect(code).toBe(0);
    const owasp = JSON.parse(io.out()) as OwaspReport;
    expect(owasp.framework).toBe("OWASP MCP Top 10");
    expect(owasp.categories).toHaveLength(10);
    expect(owasp.categories.find((c) => c.id === "MCP01:2025")?.findings.map((f) => f.code)).toEqual(["PLAINTEXT_SECRET_IN_CONFIG"]);
    expect(io.out()).not.toContain(GITHUB);
  });

  it("keeps --strict exit codes", async () => {
    expect((await cli(["--format", "owasp", "--strict"], RISKY)).code).toBe(1);
    expect((await cli(["--format", "owasp", "--strict"], CLEAN)).code).toBe(0);
  });

  it("--format json equals --json and the default text output is unchanged", async () => {
    const a = await cli(["--json"], RISKY);
    const b = await cli(["--format", "json"], RISKY);
    const strip = (s: string) => s.replace(/"(path|file)": "[^"]*"/g, '"$1": ""');
    expect(strip(b.io.out())).toBe(strip(a.io.out()));
    const text = await cli([], RISKY);
    expect(text.io.out()).toMatch(/CRITICAL\s+PLAINTEXT_SECRET_IN_CONFIG/);
    expect(text.io.out()).not.toContain("OWASP");
  });

  it("rejects unknown or conflicting formats with a usage error", async () => {
    expect((await cli(["--format", "sarif"], RISKY)).code).toBe(2);
    expect((await cli(["--format", "text", "--json"], RISKY)).code).toBe(2);
  });
});
