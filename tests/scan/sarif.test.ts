/**
 * `gatezero scan --format sarif`: emits a structurally valid SARIF v2.1.0 log
 * whose rules cover every scan finding code (with OWASP MCP Top 10 tags),
 * never leaks a raw secret, uses relative forward-slash URIs inside cwd, and
 * keeps `--strict` exit codes unchanged.
 */
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { main, type CliIO } from "../../src/cli.js";
import {
  OWASP_MAPPING,
  SARIF_LEVEL,
  buildReport,
  buildSarif,
  sarifArtifactUri,
  type DiscoveredConfig,
  type Finding,
  type FindingCode,
} from "../../src/scan/index.js";
import { VERSION } from "../../src/version.js";

const GITHUB = `ghp_${"a1B2c3D4e5".repeat(4)}`;
const OPENAI = `sk-proj-${"Zx9Yw8Vu7T".repeat(4)}`;

const RISKY = {
  mcpServers: {
    github: { command: "npx", args: ["-y", "@modelcontextprotocol/server-github"], env: { GITHUB_PERSONAL_ACCESS_TOKEN: GITHUB } },
    openai: { command: "node", args: ["server.js", `--api-key=${OPENAI}`] },
    fetch: { command: "uvx", args: ["mcp-server-fetch"] },
    filesystem: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/"] },
  },
};
const CLEAN = { mcpServers: { gated: { command: "npx", args: ["-y", "gatezero-core@0.3.2", "run", "--policy", "p.yaml"] } } };

const ALL_CODES: readonly FindingCode[] = [
  "PLAINTEXT_SECRET_IN_CONFIG",
  "LETHAL_TAINT_COMBO",
  "UNPINNED_SUPPLY_CHAIN",
  "UNBOUNDED_PRIVILEGED_TOOL",
  "TOOL_POISONING_DETECTED",
  "INVALID_CONFIG",
  "PROBE_FAILED",
];

// Minimal typed view of the SARIF fields under test.
interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  helpUri: string;
  defaultConfiguration: { level: string };
  properties: { tags: string[]; owaspMcpTop10: string[]; "security-severity"?: string };
}
interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: string;
  message: { text: string };
  locations: { physicalLocation: { artifactLocation: { uri: string; uriBaseId?: string } } }[];
  partialFingerprints: Record<string, string>;
}
interface SarifLog {
  $schema: string;
  version: string;
  runs: { tool: { driver: { name: string; informationUri: string; version: string; rules: SarifRule[] } }; results: SarifResult[] }[];
}

const dirs: string[] = [];
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
});

function captureIO(env: Record<string, string>): CliIO & { out: () => string; err: () => string } {
  let out = "";
  let err = "";
  return { stdout: { write: (s: string) => (out += s) }, stderr: { write: (s: string) => (err += s) }, env, out: () => out, err: () => err };
}

async function cli(args: string[], doc: unknown, relFile = ".mcp.json") {
  const root = await mkdtemp(join(tmpdir(), "gatezero-sarif-"));
  dirs.push(root);
  const home = join(root, "home");
  const project = join(root, "project");
  await mkdir(home, { recursive: true });
  const file = join(project, relFile);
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

const parse = (text: string): SarifLog => JSON.parse(text) as SarifLog;

const finding = (code: FindingCode, severity: Finding["severity"], file: string, message = `${code} message`): Finding => ({
  code,
  severity,
  file,
  servers: ["s"],
  message,
  fix: "fix it",
});

describe("SARIF v2.1.0 structure", () => {
  const cwd = resolve(tmpdir(), "repo");
  const file = join(cwd, ".mcp.json");
  const config: DiscoveredConfig = { path: file, client: "test", servers: [] };

  it("has the SARIF 2.1.0 envelope and the GateZero driver", () => {
    const log = buildSarif(buildReport([config], []), { cwd }) as unknown as SarifLog;
    expect(log.$schema).toBe("https://json.schemastore.org/sarif-2.1.0.json");
    expect(log.version).toBe("2.1.0");
    expect(log.runs).toHaveLength(1);
    const driver = log.runs[0]?.tool.driver;
    expect(driver?.name).toBe("GateZero");
    expect(driver?.informationUri).toBe("https://github.com/gatezero-hq/gatezero");
    expect(driver?.version).toBe(VERSION);
    expect(log.runs[0]?.results).toEqual([]);
  });

  it("declares one rule per scan finding code, with descriptions and OWASP MCP Top 10 tags", () => {
    const rules = (buildSarif(buildReport([config], []), { cwd }) as unknown as SarifLog).runs[0]?.tool.driver.rules ?? [];
    expect(rules.map((r) => r.id).sort()).toEqual([...ALL_CODES].sort());
    expect(Object.keys(OWASP_MAPPING).sort()).toEqual([...ALL_CODES].sort());
    for (const rule of rules) {
      expect(rule.name).toMatch(/^[A-Z][A-Za-z]+$/);
      expect(rule.shortDescription.text.length).toBeGreaterThan(0);
      expect(rule.fullDescription.text.length).toBeGreaterThan(0);
      expect(rule.helpUri).toMatch(/^https:\/\//);
      expect(["error", "warning", "note"]).toContain(rule.defaultConfiguration.level);
      const owasp = OWASP_MAPPING[rule.id as FindingCode];
      expect(rule.properties.owaspMcpTop10).toEqual([...owasp]);
      for (const id of owasp) {
        expect(rule.properties.tags).toContain(`external/owasp-mcp-top10/${id}`);
        expect(rule.fullDescription.text).toContain(id);
      }
    }
    const byId = Object.fromEntries(rules.map((r) => [r.id, r]));
    expect(byId["PLAINTEXT_SECRET_IN_CONFIG"]?.properties.tags).toEqual(["security", "mcp", "external/owasp-mcp-top10/MCP01:2025"]);
    expect(byId["LETHAL_TAINT_COMBO"]?.properties.tags).toContain("external/owasp-mcp-top10/MCP06:2025");
    expect(byId["PLAINTEXT_SECRET_IN_CONFIG"]?.properties["security-severity"]).toBe("9.5");
    // Operational codes are not security alerts.
    expect(byId["INVALID_CONFIG"]?.properties.tags).not.toContain("security");
    expect(byId["INVALID_CONFIG"]?.properties["security-severity"]).toBeUndefined();
  });

  it("maps severities to levels: CRITICAL/HIGH -> error, MEDIUM -> warning", () => {
    expect(SARIF_LEVEL).toEqual({ CRITICAL: "error", HIGH: "error", MEDIUM: "warning" });
    const report = buildReport([config], [
      finding("PLAINTEXT_SECRET_IN_CONFIG", "CRITICAL", file),
      finding("UNPINNED_SUPPLY_CHAIN", "HIGH", file),
      finding("UNPINNED_SUPPLY_CHAIN", "MEDIUM", file),
    ]);
    const log = buildSarif(report, { cwd }) as unknown as SarifLog;
    const results = log.runs[0]?.results ?? [];
    const rules = log.runs[0]?.tool.driver.rules ?? [];
    expect(results.map((r) => [r.ruleId, r.level])).toEqual([
      ["PLAINTEXT_SECRET_IN_CONFIG", "error"],
      ["UNPINNED_SUPPLY_CHAIN", "error"],
      ["UNPINNED_SUPPLY_CHAIN", "warning"],
    ]);
    for (const r of results) {
      expect(rules[r.ruleIndex]?.id).toBe(r.ruleId);
      expect(Object.values(r.partialFingerprints)[0]).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  it("uses cwd-relative forward-slash URIs inside cwd and file:// URIs outside", () => {
    expect(sarifArtifactUri(join(cwd, ".mcp.json"), cwd)).toEqual({ uri: ".mcp.json", uriBaseId: "%SRCROOT%" });
    expect(sarifArtifactUri(join(cwd, ".cursor", "mcp.json"), cwd)).toEqual({ uri: ".cursor/mcp.json", uriBaseId: "%SRCROOT%" });
    expect(sarifArtifactUri(join(cwd, "my dir", "mcp.json"), cwd).uri).toBe("my%20dir/mcp.json");
    const outside = sarifArtifactUri(resolve(cwd, "..", "elsewhere", "mcp.json"), cwd);
    expect(outside.uri).toMatch(/^file:\/\/\//);
    expect(outside.uri).not.toContain("\\");
    expect(outside.uriBaseId).toBeUndefined();
    // A sibling directory that merely shares a name prefix is outside.
    expect(sarifArtifactUri(`${cwd}-other${join("/", "mcp.json")}`, cwd).uri).toMatch(/^file:/);
  });

  it("scrubs secret-looking text from messages as defense in depth", () => {
    const leaky = finding("PROBE_FAILED", "MEDIUM", file, `Could not list tools: server said ${GITHUB} is invalid.`);
    const out = JSON.stringify(buildSarif(buildReport([config], [leaky]), { cwd }));
    expect(out).not.toContain(GITHUB);
    expect(out).toContain("[REDACTED:github_token]");
  });
});

describe("gatezero scan --format sarif", () => {
  it("emits SARIF on stdout with masked secrets and relative URIs", async () => {
    const { code, io } = await cli(["--format", "sarif"], RISKY, ".cursor/mcp.json");
    expect(code).toBe(0);
    expect(io.err()).toBe("");
    const out = io.out();
    expect(out).not.toContain(GITHUB);
    expect(out).not.toContain(OPENAI);
    expect(out).not.toContain("\u001b[");
    const log = parse(out);
    expect(log.version).toBe("2.1.0");
    const results = log.runs[0]?.results ?? [];
    expect(results.length).toBeGreaterThan(0);
    const ids = new Set(results.map((r) => r.ruleId));
    expect(ids).toContain("PLAINTEXT_SECRET_IN_CONFIG");
    expect(ids).toContain("LETHAL_TAINT_COMBO");
    expect(ids).toContain("UNPINNED_SUPPLY_CHAIN");
    const secret = results.find((r) => r.ruleId === "PLAINTEXT_SECRET_IN_CONFIG" && r.message.text.includes("ghp_"));
    expect(secret?.message.text).toContain("ghp_***");
    expect(secret?.level).toBe("error");
    for (const r of results) {
      expect(r.locations[0]?.physicalLocation.artifactLocation).toEqual({ uri: ".cursor/mcp.json", uriBaseId: "%SRCROOT%" });
      expect(r.message.text.length).toBeGreaterThan(0);
    }
  });

  it("keeps --strict exit codes", async () => {
    const risky = await cli(["--format", "sarif", "--strict"], RISKY);
    expect(risky.code).toBe(1);
    // The SARIF log is still written in full when --strict fails the run.
    expect(parse(risky.io.out()).runs[0]?.results.length).toBeGreaterThan(0);
    expect((await cli(["--format", "sarif", "--strict"], CLEAN)).code).toBe(0);
    expect((await cli(["--format", "sarif"], RISKY)).code).toBe(0);
  });

  it("is listed in --help", async () => {
    const { code, io } = await cli(["--help"], CLEAN);
    expect(code).toBe(0);
    expect(io.out()).toMatch(/sarif: SARIF v2\.1\.0/);
  });
});
