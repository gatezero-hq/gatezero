# 3-second check: `npx gatezero-core@0.3.4 scan`

[← GateZero README](../README.md) · [All docs](README.md)

Find out what your AI agents can reach right now. No install, no config, no network:

```bash
npx gatezero-core@0.3.4 scan
```

It reads (never modifies, never executes) the MCP configs of Claude Desktop, Claude Code, Cursor, VS Code and Windsurf on Windows, macOS and Linux, plus `.mcp.json` / `.cursor/mcp.json` / `.vscode/mcp.json` in the current directory, and reports:

| Finding | Severity | What it means |
|---|---|---|
| `PLAINTEXT_SECRET_IN_CONFIG` | CRITICAL | API keys / tokens / DB passwords sitting in `env`, `args`, headers or URLs (printed masked: `sk-***`, `[REDACTED]`) |
| `LETHAL_TAINT_COMBO` | CRITICAL | An untrusted-input server (fetch, browser, email, Slack, GitHub...) next to an unguarded privileged one (filesystem, shell, database, payments...) |
| `UNPINNED_SUPPLY_CHAIN` | HIGH / MEDIUM | `npx -y pkg` / `uvx pkg` without an exact version (the next release runs with your keys), or tool definitions nobody pins |
| `UNBOUNDED_PRIVILEGED_TOOL` | HIGH | Payment, database, shell or filesystem servers with no spend mandate or approval layer |
| `TOOL_POISONING_DETECTED` | CRITICAL | (`--probe` only) a tool description hides instructions for the model |

```
 CRITICAL  PLAINTEXT_SECRET_IN_CONFIG  ~/.cursor/mcp.json › github
           env.GITHUB_PERSONAL_ACCESS_TOKEN holds a plaintext GitHub token (ghp_***)
 CRITICAL  LETHAL_TAINT_COMBO          ~/.cursor/mcp.json › fetch + filesystem
           Untrusted input fetch (fetch) can steer privileged filesystem (filesystem): ...

  Summary:  2 CRITICAL   3 HIGH   1 MEDIUM
  → Run "npx gatezero-core scan --fix" to generate a fail-closed policy
```

- `--fix` writes `gatezero-policy.yaml` (default deny, destructive tools denied, writes behind approval, untrusted sources tainting the session, schema pinning on) and `mcp.gatezero.json` (the same servers wrapped by `gatezero run`) next to you. Your IDE config is never touched, existing files are never overwritten, and no secret value is copied.
- `--json` for machine-readable output, `--strict` to exit 1 on any CRITICAL/HIGH finding (CI).
- `--format owasp` groups the same findings by [OWASP MCP Top 10](#owasp-mcp-top-10-mapping) category (Markdown; add `--json` for JSON). Exit codes are unchanged.
- `--format sarif` writes a [SARIF v2.1.0](#sarif-v210-github-code-scanning) log for GitHub code scanning and other SARIF tools. Exit codes are unchanged.
- `--probe` (opt-in, it starts the configured servers) reads each server's `tools/list`, runs the tool-poisoning detector and prints exact `sha256:` schema pins. No tool is ever called.
- `gatezero scan path/to/mcp.json` or `--config <file>` scans a specific file.

## OWASP MCP Top 10 mapping

`--format owasp` re-labels the findings above by [OWASP MCP Top 10 (2025, beta)](https://owasp.org/www-project-mcp-top-10/) category. It adds no checks and invents no findings. A category no scan check covers shows as `not checked`, which is not a clean result.

| OWASP category | Scan check |
| --- | --- |
| MCP01:2025 Token Mismanagement & Secret Exposure | `PLAINTEXT_SECRET_IN_CONFIG` |
| MCP02:2025 Privilege Escalation via Scope Creep | `UNBOUNDED_PRIVILEGED_TOOL` |
| MCP03:2025 Tool Poisoning | `TOOL_POISONING_DETECTED` (`--probe` only) |
| MCP04:2025 Software Supply Chain Attacks & Dependency Tampering | `UNPINNED_SUPPLY_CHAIN` |
| MCP06:2025 Prompt Injection via Contextual Payloads | `LETHAL_TAINT_COMBO` |
| MCP05, MCP07–MCP10 | not checked by `gatezero scan` |

`INVALID_CONFIG` and `PROBE_FAILED` are listed separately as unmapped.

```bash
npx gatezero-core@0.3.4 scan --format owasp
```

```
| Category | Title | Status | Scan checks |
| --- | --- | --- | --- |
| MCP01:2025 | Token Mismanagement & Secret Exposure | 1 CRITICAL | PLAINTEXT_SECRET_IN_CONFIG |
| MCP02:2025 | Privilege Escalation via Scope Creep | 1 HIGH | UNBOUNDED_PRIVILEGED_TOOL |
| MCP03:2025 | Tool Poisoning | not checked | - |
| MCP04:2025 | Software Supply Chain Attacks & Dependency Tampering | 2 HIGH, 1 MEDIUM | UNPINNED_SUPPLY_CHAIN |
| MCP06:2025 | Prompt Injection via Contextual Payloads | 2 CRITICAL | LETHAL_TAINT_COMBO |
...
```

The Markdown report then lists each finding under its category. `--format owasp --json` gives the same view as JSON, and `--strict` still exits 1 on any CRITICAL/HIGH finding.

## SARIF v2.1.0 (GitHub code scanning)

```bash
npx gatezero-core scan --format sarif --strict > gatezero.sarif
```

`--format sarif` prints a SARIF v2.1.0 log (`$schema: https://json.schemastore.org/sarif-2.1.0.json`) on stdout. It is the same findings, relabelled. No checks are added and no findings are invented.

- `runs[0].tool.driver` is `GateZero` with its version and one rule per scan check (all seven codes, including `INVALID_CONFIG` and `PROBE_FAILED`). Each rule has a description, a `helpUri` and OWASP MCP Top 10 tags (`external/owasp-mcp-top10/MCP01:2025`, ...). Security rules also carry a `security-severity` score. The two operational codes have no `security` tag.
- Each finding becomes one result. `level` is `error` for CRITICAL and HIGH and `warning` for MEDIUM (a LOW severity would map to `note`; the scanner has none today).
- `locations[0].physicalLocation.artifactLocation.uri` is relative to the current directory with forward slashes (`.cursor/mcp.json`, base `%SRCROOT%`) when the config is inside it, and an absolute `file://` URI otherwise. Run the scan from the repository root so alerts land on the right file.
- `message.text` holds the masked message, the server names and the fix. Secret values are never written: they are masked when found, and every text field is passed through GateZero's built-in secret detectors again before it is written, because SARIF files get uploaded.
- `partialFingerprints` is a hash of rule, URI, servers and masked text, so code scanning keeps an alert stable across runs.
- `--strict` still exits 1 on any CRITICAL or HIGH finding, and the full SARIF log is still written when it does.

## CI (GitHub Actions)

The repository root is a composite action. It scans the PR, uploads SARIF to code scanning (so findings show up as alerts and PR annotations), and then fails the job on any CRITICAL or HIGH finding. Add `.github/workflows/mcp-security.yml`:

```yaml
name: MCP security
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # SARIF upload to code scanning
jobs:
  gatezero:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: gatezero-hq/gatezero@v0.3.4   # runs gatezero-core@0.3.4 by default
```

The scan step never aborts early. It records the exit code of `npx --yes gatezero-core@<version> scan --format <format> [--strict] -- <path>`, writes the SARIF log to `sarif-file`, and uploads it with `github/codeql-action/upload-sarif@v4` (category `gatezero`). The upload runs even when the scan found issues. A last gate step then exits with the recorded code. With `format: owasp` the Markdown report is printed and also appended to the job summary.

| Input | Default | Notes |
| --- | --- | --- |
| `path` | `.` | Config file or project directory. Passed after `--`, so it is never read as a flag |
| `config` | (empty) | Config file(s), one per line, passed as `--config`. When set, `path` is ignored |
| `strict` | `true` | `true` passes `--strict`: CRITICAL/HIGH findings fail the job (after the upload) |
| `format` | `sarif` | `sarif`, `owasp`, `text` or `json` |
| `sarif-file` | `gatezero.sarif` | Where the SARIF log is written (format `sarif`) |
| `upload-sarif` | `true` | Upload to code scanning (format `sarif`; needs `security-events: write`) |
| `version` | `0.3.4` | An exact semver, or `latest`. Ranges and other tags are rejected. Avoid `latest`: it runs whatever was published last, which is the risk `UNPINNED_SUPPLY_CHAIN` flags |
| `probe` | `false` | `true` adds `--probe`, which **starts the configured servers**. Only enable it for configs you trust |
| `fail-on-findings` | (empty) | Deprecated alias of `strict` from v0.3.3. When set, it overrides `strict` |

Outputs: `exit-code` (0 clean, or findings without strict; 1 findings in strict mode; 2 a usage or scan error) and `sarif-file`.

Inputs reach the scripts through environment variables, never through `${{ }}` interpolation. Any invalid input fails the job before anything is installed. A scan error (exit code 2) always fails the job, even with `strict: false`, and a run with no recorded exit code fails too (fail-closed). On pull requests from forks the `GITHUB_TOKEN` is read-only, so the SARIF upload fails. For fork PRs use `upload-sarif: false` (and `format: owasp` for the job summary). Node.js >= 20 is required (GitHub-hosted runners ship it; otherwise add `actions/setup-node`).

## Policy templates

[`examples/policies/`](../examples/policies/) holds four fail-closed starting points for a policy behind `gatezero run`. Each one is loaded by the strict policy schema and checked for its documented decisions by the test suite:

| Template | Allowed | Human approval (exact arguments, single use) | Denied |
| --- | --- | --- | --- |
| [`mcp-trader.yaml`](../examples/policies/mcp-trader.yaml) | quotes, bars, positions, orders (read) | every order, $500/order and $2,000/day integer-cent budget; cancels | withdrawals, transfers, leverage, liquidations; orders from a news-tainted session |
| [`unifi-mcp.yaml`](../examples/policies/unifi-mcp.yaml) | `get_*` / `list_*` telemetry | firewall, port-forward, VLAN, WLAN, route and device config; restarts, upgrades, client blocks | factory reset, forget/remove device, backup restore, site delete |
| [`sql-database.yaml`](../examples/policies/sql-database.yaml) | single-statement `SELECT` / `EXPLAIN` | every other statement via `execute` | `DROP`, `TRUNCATE`, `DELETE`, multi-statement, `EXPLAIN ANALYZE` via `query` |
| [`github-guarded.yaml`](../examples/policies/github-guarded.yaml) | repo reads; issue/PR/comment and `fetch` reads (these **taint** the session) | merge, push, branch, issue/PR/comment writes | deletes, force pushes; merge/push from a tainted session |

Tool names are generic. Check them against your server's `tools/list` (or record them with `gatezero learn`), replace the `<your-...-server>@<exact-version>` placeholders, and add exact schema pins with `gatezero pin`. The templates are not part of the npm package.
