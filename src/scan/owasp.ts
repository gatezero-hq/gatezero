/**
 * OWASP MCP Top 10 (2025, beta) view of a `gatezero scan` report.
 *
 * This is a pure re-labelling of findings the scanner already produced: it
 * adds no checks and never invents findings. Each existing FindingCode maps
 * to the OWASP categories it is evidence for; categories that no scan check
 * covers are reported as "not checked" (never as "clean").
 *
 * Source: https://owasp.org/www-project-mcp-top-10/
 */
import type { Finding, FindingCode, ScanReport, Severity } from "./types.js";

export const OWASP_MCP_TOP10_VERSION = "2025";

export const OWASP_MCP_CATEGORIES = [
  { id: "MCP01:2025", title: "Token Mismanagement & Secret Exposure" },
  { id: "MCP02:2025", title: "Privilege Escalation via Scope Creep" },
  { id: "MCP03:2025", title: "Tool Poisoning" },
  { id: "MCP04:2025", title: "Software Supply Chain Attacks & Dependency Tampering" },
  { id: "MCP05:2025", title: "Command Injection & Execution" },
  { id: "MCP06:2025", title: "Prompt Injection via Contextual Payloads" },
  { id: "MCP07:2025", title: "Insufficient Authentication & Authorization" },
  { id: "MCP08:2025", title: "Lack of Audit and Telemetry" },
  { id: "MCP09:2025", title: "Shadow MCP Servers" },
  { id: "MCP10:2025", title: "Context Injection & Over-Sharing" },
] as const;

export type OwaspMcpId = (typeof OWASP_MCP_CATEGORIES)[number]["id"];

/**
 * Exhaustive by construction: adding a FindingCode without deciding its
 * OWASP mapping is a compile error. An empty list means the code is an
 * operational problem (the scan could not inspect something), not a risk.
 */
export const OWASP_MAPPING: Readonly<Record<FindingCode, readonly OwaspMcpId[]>> = {
  PLAINTEXT_SECRET_IN_CONFIG: ["MCP01:2025"],
  UNBOUNDED_PRIVILEGED_TOOL: ["MCP02:2025"],
  TOOL_POISONING_DETECTED: ["MCP03:2025"],
  UNPINNED_SUPPLY_CHAIN: ["MCP04:2025"],
  LETHAL_TAINT_COMBO: ["MCP06:2025"],
  INVALID_CONFIG: [],
  PROBE_FAILED: [],
};

/** Codes that only `--probe` can produce: their category is unchecked offline. */
const PROBE_ONLY: ReadonlySet<FindingCode> = new Set<FindingCode>(["TOOL_POISONING_DETECTED", "PROBE_FAILED"]);

export function owaspCategoriesFor(code: FindingCode): readonly OwaspMcpId[] {
  return OWASP_MAPPING[code];
}

export type OwaspCoverage = "checked" | "not_checked";

export interface OwaspCategoryResult {
  readonly id: OwaspMcpId;
  readonly title: string;
  readonly coverage: OwaspCoverage;
  /** Scan check codes that provide evidence for this category. */
  readonly checks: readonly FindingCode[];
  readonly findings: readonly Finding[];
  readonly counts: Readonly<Record<Severity, number>>;
}

export interface OwaspReport {
  readonly framework: "OWASP MCP Top 10";
  readonly frameworkVersion: string;
  readonly scannerVersion: string;
  readonly probe: boolean;
  readonly summary: { readonly servers: number; readonly configs: number; readonly categoriesWithFindings: number; readonly categoriesChecked: number };
  readonly categories: readonly OwaspCategoryResult[];
  /** Findings with no OWASP category (e.g. INVALID_CONFIG, PROBE_FAILED). */
  readonly unmapped: readonly Finding[];
}

export function buildOwaspReport(report: ScanReport): OwaspReport {
  const probe = report.probes !== undefined;
  const categories = OWASP_MCP_CATEGORIES.map((cat): OwaspCategoryResult => {
    const allChecks = (Object.keys(OWASP_MAPPING) as FindingCode[]).filter((code) => OWASP_MAPPING[code].includes(cat.id));
    const checks = allChecks.filter((code) => probe || !PROBE_ONLY.has(code));
    const findings = report.findings.filter((f) => OWASP_MAPPING[f.code].includes(cat.id));
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0 };
    for (const f of findings) counts[f.severity]++;
    return { id: cat.id, title: cat.title, coverage: checks.length > 0 ? "checked" : "not_checked", checks, findings, counts };
  });
  return {
    framework: "OWASP MCP Top 10",
    frameworkVersion: OWASP_MCP_TOP10_VERSION,
    scannerVersion: report.version,
    probe,
    summary: {
      servers: report.summary.servers,
      configs: report.summary.configs,
      categoriesWithFindings: categories.filter((c) => c.findings.length > 0).length,
      categoriesChecked: categories.filter((c) => c.coverage === "checked").length,
    },
    categories,
    unmapped: report.findings.filter((f) => OWASP_MAPPING[f.code].length === 0),
  };
}

export function renderOwaspJson(report: ScanReport): string {
  return `${JSON.stringify(buildOwaspReport(report), null, 2)}\n`;
}

/** Keep a value on one Markdown line (and out of table syntax). */
const md = (s: string): string => s.replace(/[\r\n]+/g, " ").replace(/\|/g, "\\|");

function statusOf(c: OwaspCategoryResult): string {
  if (c.coverage === "not_checked") return "not checked";
  if (c.findings.length === 0) return "no findings";
  const parts = (["CRITICAL", "HIGH", "MEDIUM"] as const).filter((s) => c.counts[s] > 0).map((s) => `${c.counts[s]} ${s}`);
  return parts.join(", ");
}

export interface OwaspRenderOptions {
  /** Map absolute paths for display (e.g. `~/...`). */
  readonly displayPath?: (path: string) => string;
}

/** Markdown summary: renders in a terminal as plain text and pastes cleanly into an issue or PR. */
export function renderOwaspMarkdown(report: ScanReport, options: OwaspRenderOptions = {}): string {
  const owasp = buildOwaspReport(report);
  const show = options.displayPath ?? ((p: string): string => p);
  const lines: string[] = [];
  lines.push(`# GateZero scan: OWASP MCP Top 10 (${owasp.frameworkVersion})`);
  lines.push("");
  lines.push(
    `Scanner v${owasp.scannerVersion} · ${owasp.probe ? "--probe" : "offline"} · ${owasp.summary.configs} config file${owasp.summary.configs === 1 ? "" : "s"} · ${owasp.summary.servers} MCP server${owasp.summary.servers === 1 ? "" : "s"}`,
  );
  lines.push("");
  lines.push("| Category | Title | Status | Scan checks |");
  lines.push("| --- | --- | --- | --- |");
  for (const c of owasp.categories) {
    lines.push(`| ${c.id} | ${c.title} | ${statusOf(c)} | ${c.checks.length > 0 ? c.checks.join(", ") : "-"} |`);
  }
  lines.push("");
  lines.push(
    `${owasp.summary.categoriesWithFindings} of ${owasp.summary.categoriesChecked} checked categories have findings. "not checked" means \`gatezero scan\` has no check for that category${owasp.probe ? "" : " (or it needs --probe)"}; it is not a clean result.`,
  );

  for (const c of owasp.categories) {
    if (c.findings.length === 0) continue;
    lines.push("");
    lines.push(`## ${c.id} ${c.title}`);
    lines.push("");
    for (const f of c.findings) {
      const where = `${show(f.file)}${f.servers.length > 0 ? ` › ${f.servers.join(" + ")}` : ""}`;
      lines.push(`- **${f.severity}** \`${f.code}\` (${md(where)}): ${md(f.message)}`);
      lines.push(`  - fix: ${md(f.fix)}`);
    }
  }

  if (owasp.unmapped.length > 0) {
    lines.push("");
    lines.push("## Not mapped to an OWASP category");
    lines.push("");
    for (const f of owasp.unmapped) lines.push(`- **${f.severity}** \`${f.code}\` (${md(show(f.file))}): ${md(f.message)}`);
  }
  lines.push("");
  lines.push("Mapping: https://owasp.org/www-project-mcp-top-10/ (beta). Secret values are never printed.");
  return `${lines.join("\n")}\n`;
}
