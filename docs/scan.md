# 3-second check: `npx gatezero-core@0.3.3 scan`

[← GateZero README](../README.md) · [All docs](README.md)

Find out what your AI agents can reach right now. No install, no config, no network:

```bash
npx gatezero-core@0.3.3 scan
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
npx gatezero-core@0.3.3 scan --format owasp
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

## CI (GitHub Actions)

The repository is a composite action. Add `.github/workflows/mcp-security.yml`:

```yaml
name: MCP security
on: [push, pull_request]
permissions:
  contents: read
jobs:
  mcp-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: gatezero-hq/gatezero@v0.3.3
        with:
          path: .                  # config file or project directory
          format: owasp            # owasp | text | json
          fail-on-findings: true   # passes --strict: exit 1 on any CRITICAL/HIGH finding
```

It runs `npx gatezero-core@<version> scan --format <format> [--strict] [--probe] -- <path>` and keeps that exit code. With `format: owasp` the Markdown report is printed and also appended to the job summary. With `fail-on-findings: false` the step passes on findings and fails only if the scan itself errors.

| Input | Default | Notes |
| --- | --- | --- |
| `path` | `.` | Passed after `--`, so it is never read as a flag |
| `format` | `owasp` | `owasp`, `text` or `json` |
| `version` | `0.3.3` | Exact semver only (`latest`, ranges and tags are rejected) |
| `fail-on-findings` | `true` | `true` / `false` |
| `probe` | `false` | `true` adds `--probe`, which **starts the configured servers**. Only enable it for configs you trust |

Inputs reach the script through environment variables, never through `${{ }}` interpolation. Any invalid input fails the step before anything is installed. Node.js >= 20 is required (GitHub-hosted runners ship it; otherwise add `actions/setup-node`).
