/**
 * SARIF v2.1.0 view of a `gatezero scan` report (`--format sarif`), for
 * GitHub code scanning and any other SARIF consumer.
 *
 * Like the OWASP view, this is a pure re-labelling of findings the scanner
 * already produced: no checks are added, no findings are invented.
 *
 * Secrets: findings never hold raw secret values (see types.ts). As defense
 * in depth, every free-text field written to SARIF is additionally passed
 * through the audit redactor's built-in secret detectors, because a SARIF
 * file is uploaded to a third-party service.
 *
 * Spec: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
 */
import { isAbsolute, relative, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { DETECTOR_NAMES } from "../audit/detectors.js";
import { redactText } from "../audit/redactor.js";
import { sha256Hex } from "../utils/canonical.js";
import { OWASP_MAPPING, OWASP_MCP_CATEGORIES } from "./owasp.js";
import type { Finding, FindingCode, ScanReport, Severity } from "./types.js";

export const SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json";
export const SARIF_VERSION = "2.1.0";
export const GATEZERO_INFORMATION_URI = "https://github.com/gatezero-hq/gatezero";
const SCAN_HELP_URI = `${GATEZERO_INFORMATION_URI}/blob/main/docs/scan.md`;

export type SarifLevel = "error" | "warning" | "note";

/**
 * Severity -> SARIF level. Exhaustive by construction: adding a Severity
 * without deciding its level is a compile error. The scanner has no LOW
 * severity today; one would map to "note".
 */
export const SARIF_LEVEL: Readonly<Record<Severity, SarifLevel>> = {
  CRITICAL: "error",
  HIGH: "error",
  MEDIUM: "warning",
};

/** GitHub code scanning severity score (0.0-10.0) for each scanner severity. */
const SECURITY_SEVERITY: Readonly<Record<Severity, string>> = { CRITICAL: "9.5", HIGH: "8.0", MEDIUM: "5.0" };

interface RuleDoc {
  readonly name: string;
  readonly short: string;
  readonly full: string;
  /** Highest severity the check can report (rule default). */
  readonly severity: Severity;
  /** false: operational problem (the scan could not inspect something), not a security risk. */
  readonly security: boolean;
}

/** Exhaustive: adding a FindingCode without documenting its SARIF rule is a compile error. */
export const SARIF_RULE_DOCS: Readonly<Record<FindingCode, RuleDoc>> = {
  PLAINTEXT_SECRET_IN_CONFIG: {
    name: "PlaintextSecretInConfig",
    short: "Plaintext secret in an MCP client config",
    full: "An API key, token or password sits in plain text in a server's env, args, headers or URL. Anything that can read the config, or the agent it configures, can read the secret.",
    severity: "CRITICAL",
    security: true,
  },
  LETHAL_TAINT_COMBO: {
    name: "LethalTaintCombo",
    short: "Untrusted-input server next to an unguarded privileged server",
    full: "A server that brings attacker-controllable data into the agent's context (fetch, browser, email, issues) is configured alongside an unguarded privileged server (filesystem, shell, database, payments). A prompt injection in the untrusted data can steer the privileged tools.",
    severity: "CRITICAL",
    security: true,
  },
  UNPINNED_SUPPLY_CHAIN: {
    name: "UnpinnedSupplyChain",
    short: "MCP server package or tool definitions are not pinned",
    full: "The server is launched as `npx -y pkg` / `uvx pkg` without an exact version, or its tool definitions are not pinned. The next upstream release runs with the agent's credentials without review.",
    severity: "HIGH",
    security: true,
  },
  UNBOUNDED_PRIVILEGED_TOOL: {
    name: "UnboundedPrivilegedTool",
    short: "Privileged MCP server without a spend mandate or approval layer",
    full: "A payment, database, shell or filesystem server is reachable without a deterministic policy, spend mandate or human approval in front of it.",
    severity: "HIGH",
    security: true,
  },
  TOOL_POISONING_DETECTED: {
    name: "ToolPoisoningDetected",
    short: "Tool description hides instructions for the model",
    full: "A tool definition returned by tools/list contains hidden instructions aimed at the model (detected only with --probe).",
    severity: "CRITICAL",
    security: true,
  },
  INVALID_CONFIG: {
    name: "InvalidConfig",
    short: "MCP config could not be scanned",
    full: "The config file exists but could not be read or parsed, so its servers were not checked.",
    severity: "MEDIUM",
    security: false,
  },
  PROBE_FAILED: {
    name: "ProbeFailed",
    short: "MCP server could not be probed",
    full: "With --probe, the server did not start or did not answer tools/list, so its tool definitions were not checked.",
    severity: "MEDIUM",
    security: false,
  },
};

/** Stable rule order: the order of SARIF_RULE_DOCS. */
export const SARIF_RULE_IDS = Object.keys(SARIF_RULE_DOCS) as FindingCode[];

const TEXT_REDACTION = { keys: [], detectors: DETECTOR_NAMES } as const;

/** Defense in depth: strip anything that still looks like a secret from free text. */
function scrub(text: string): string {
  return redactText(text, TEXT_REDACTION);
}

const OWASP_TITLE: ReadonlyMap<string, string> = new Map(OWASP_MCP_CATEGORIES.map((c) => [c.id, c.title]));

export interface SarifRenderOptions {
  /** Directory relative URIs are computed against (default: process.cwd()). */
  readonly cwd?: string;
}

/**
 * Artifact URI for a finding's file: relative to `cwd` with forward slashes
 * when the file is inside it (GitHub resolves those against the checkout);
 * otherwise an absolute `file://` URI. Path segments are percent-encoded.
 */
export function sarifArtifactUri(file: string, cwd: string): { readonly uri: string; readonly uriBaseId?: "%SRCROOT%" } {
  const rel = relative(cwd, file);
  const segments = rel.split(/[\\/]+/);
  const inside = rel.length > 0 && !isAbsolute(rel) && segments[0] !== "..";
  if (inside) return { uri: segments.map(encodeURIComponent).join("/"), uriBaseId: "%SRCROOT%" };
  return { uri: pathToFileURL(file).href };
}

function ruleFor(code: FindingCode): Record<string, unknown> {
  const doc = SARIF_RULE_DOCS[code];
  const owasp = OWASP_MAPPING[code];
  const owaspText = owasp.length > 0 ? ` OWASP MCP Top 10: ${owasp.map((id) => `${id} ${OWASP_TITLE.get(id) ?? ""}`.trim()).join("; ")}.` : "";
  return {
    id: code,
    name: doc.name,
    shortDescription: { text: doc.short },
    fullDescription: { text: `${doc.full}${owaspText}` },
    helpUri: SCAN_HELP_URI,
    help: { text: `${doc.full}${owaspText} See ${SCAN_HELP_URI}` },
    defaultConfiguration: { level: SARIF_LEVEL[doc.severity] },
    properties: {
      tags: [...(doc.security ? ["security"] : []), "mcp", ...owasp.map((id) => `external/owasp-mcp-top10/${id}`)],
      precision: "high",
      ...(doc.security ? { "security-severity": SECURITY_SEVERITY[doc.severity] } : {}),
      owaspMcpTop10: [...owasp],
    },
  };
}

function resultFor(f: Finding, ruleIndex: number, cwd: string): Record<string, unknown> {
  const location = sarifArtifactUri(f.file, cwd);
  const where = f.servers.length > 0 ? ` [server: ${f.servers.join(" + ")}]` : "";
  const text = scrub(`${f.message}${where} Fix: ${f.fix}`);
  return {
    ruleId: f.code,
    ruleIndex,
    level: SARIF_LEVEL[f.severity],
    message: { text },
    locations: [{ physicalLocation: { artifactLocation: location } }],
    // Stable across runs and machines (relative URI, masked text only), so code scanning de-duplicates alerts.
    partialFingerprints: { "gatezeroFinding/v1": sha256Hex(`${f.code}\n${location.uri}\n${f.servers.join("\n")}\n${text}`) },
    properties: {
      severity: f.severity,
      servers: f.servers.map(scrub),
      owaspMcpTop10: [...OWASP_MAPPING[f.code]],
    },
  };
}

/** Build the SARIF v2.1.0 log object. */
export function buildSarif(report: ScanReport, options: SarifRenderOptions = {}): Record<string, unknown> {
  const cwd = options.cwd ?? process.cwd();
  const ruleIndex = new Map(SARIF_RULE_IDS.map((id, i) => [id, i]));
  return {
    $schema: SARIF_SCHEMA_URI,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: "GateZero",
            informationUri: GATEZERO_INFORMATION_URI,
            version: report.version,
            semanticVersion: report.version,
            rules: SARIF_RULE_IDS.map(ruleFor),
          },
        },
        originalUriBaseIds: { "%SRCROOT%": { uri: pathToFileURL(cwd.endsWith(sep) ? cwd : `${cwd}${sep}`).href } },
        invocations: [{ executionSuccessful: true }],
        results: report.findings.map((f) => resultFor(f, ruleIndex.get(f.code) ?? -1, cwd)),
        properties: { probe: report.probes !== undefined, servers: report.summary.servers, configs: report.summary.configs },
      },
    ],
  };
}

export function renderSarif(report: ScanReport, options: SarifRenderOptions = {}): string {
  return `${JSON.stringify(buildSarif(report, options), null, 2)}\n`;
}
