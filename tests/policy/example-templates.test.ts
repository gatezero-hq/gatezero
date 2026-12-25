/**
 * Ready-to-use policy templates in examples/policies/: each one must load
 * through the real strict loader (no unknown keys, no schema errors), stay
 * fail-closed (default deny), and produce the decisions its comments promise.
 */
import { readFile, readdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { evaluatePolicy, loadPolicyFromFile, parsePolicy, type EvaluationContext, type LoadedPolicy } from "../../src/policy/index.js";

const DIR = fileURLToPath(new URL("../../examples/policies/", import.meta.url));
const TEMPLATES = ["mcp-trader.yaml", "unifi-mcp.yaml", "sql-database.yaml", "github-guarded.yaml"] as const;

const TRUSTED: EvaluationContext = { timestamp: "2026-12-25T12:00:00.000Z", agentId: "agent-1" };
const TAINTED: EvaluationContext = { ...TRUSTED, integrity: "untrusted" };

async function load(name: string): Promise<LoadedPolicy> {
  const result = await loadPolicyFromFile(join(DIR, name));
  if (!result.ok) throw new Error(`${name}: ${result.error.message}\n${result.error.issues.map((i) => `  ${i.path}: ${i.message}`).join("\n")}`);
  return result.value;
}

function effect(policy: LoadedPolicy, server: string, tool: string, args: Record<string, unknown> = {}, ctx: EvaluationContext = TRUSTED): string {
  return evaluatePolicy(policy, { server, tool, arguments: args }, ctx).effect;
}

describe("examples/policies templates", () => {
  it("ships exactly the documented templates", async () => {
    const files = (await readdir(DIR)).filter((f) => f.endsWith(".yaml")).sort();
    expect(files).toEqual([...TEMPLATES].sort());
  });

  it.each(TEMPLATES)("%s loads through the strict policy schema and is default-deny", async (name) => {
    const { policy } = await load(name);
    expect(policy.default).toBe("deny");
    expect(policy.rules.length).toBeGreaterThan(0);
    expect(policy.audit?.hash_chain).toBe(true);
  });

  it.each(TEMPLATES)("%s would be rejected with an extra unknown key (the check is strict)", async (name) => {
    const source = await readFile(join(DIR, name), "utf8");
    const result = parsePolicy(source.replace(/^default: deny$/m, "default: deny\npermissive_mode: true"));
    expect(result.ok).toBe(false);
  });

  it.each(TEMPLATES)("%s denies unknown tools and unknown servers", async (name) => {
    const loaded = await load(name);
    const server = Object.keys(loaded.policy.servers)[0] ?? "";
    expect(effect(loaded, server, "totally_unknown_tool")).toBe("deny");
    expect(effect(loaded, "not-a-server", "get_quote")).toBe("deny");
  });
});

describe("mcp-trader.yaml", () => {
  it("allows market reads, approves orders, denies money movement", async () => {
    const p = await load("mcp-trader.yaml");
    expect(effect(p, "trader", "get_quote", { symbol: "AAPL" })).toBe("allow");
    expect(effect(p, "trader", "get_positions")).toBe("allow");
    expect(effect(p, "trader", "place_order", { symbol: "AAPL", side: "buy", notional_cents: 10000 })).toBe("require_approval");
    expect(effect(p, "trader", "cancel_order", { id: "o1" })).toBe("require_approval");
    expect(effect(p, "trader", "withdraw_funds", { amount: 1 })).toBe("deny");
    expect(effect(p, "trader", "transfer_cash")).toBe("deny");
    expect(effect(p, "trader", "set_leverage", { leverage: 10 })).toBe("deny");
    expect(effect(p, "trader", "close_all_positions")).toBe("deny");
  });

  it("has an integer-cent budget covering every order tool", async () => {
    const { policy } = await load("mcp-trader.yaml");
    expect(policy.budget?.currency).toBe("USD");
    expect(Number.isSafeInteger(policy.budget?.max_per_call_minor)).toBe(true);
    expect(Number.isSafeInteger(policy.budget?.window_limit_minor)).toBe(true);
    const metered = policy.budget?.cost_extractors.flatMap((e) => e.tools) ?? [];
    const orderRule = policy.rules.find((r) => r.id === "approve-orders");
    expect(orderRule?.tools.every((t) => metered.includes(t))).toBe(true);
  });

  it("news taints the session; a tainted session cannot place orders", async () => {
    const p = await load("mcp-trader.yaml");
    const news = evaluatePolicy(p, { server: "trader", tool: "get_news", arguments: {} }, TRUSTED);
    expect(news.effect).toBe("allow");
    expect(news.flow?.untrustedSource).toBe(true);
    expect(effect(p, "trader", "get_quote", {}, TAINTED)).toBe("allow");
    expect(effect(p, "trader", "place_order", { notional_cents: 100 }, TAINTED)).toBe("deny");
    // Cancels reduce exposure: one-shot declassification instead of a hard deny.
    expect(effect(p, "trader", "cancel_order", { id: "o1" }, TAINTED)).toBe("require_approval");
  });
});

describe("unifi-mcp.yaml", () => {
  it("allows telemetry, approves config writes, denies destructive resets", async () => {
    const p = await load("unifi-mcp.yaml");
    expect(effect(p, "unifi", "list_devices")).toBe("allow");
    expect(effect(p, "unifi", "get_network_health")).toBe("allow");
    expect(effect(p, "unifi", "list_firewall_rules")).toBe("allow");
    expect(effect(p, "unifi", "create_firewall_rule", { action: "drop" })).toBe("require_approval");
    expect(effect(p, "unifi", "update_vlan", { id: 10 })).toBe("require_approval");
    expect(effect(p, "unifi", "update_network", { id: "lan" })).toBe("require_approval");
    expect(effect(p, "unifi", "restart_device", { mac: "aa" })).toBe("require_approval");
    expect(effect(p, "unifi", "factory_reset_device", { mac: "aa" })).toBe("deny");
    expect(effect(p, "unifi", "reset_controller")).toBe("deny");
    expect(effect(p, "unifi", "forget_device", { mac: "aa" })).toBe("deny");
    expect(effect(p, "unifi", "restore_backup", { id: "b" })).toBe("deny");
  });
});

describe("sql-database.yaml", () => {
  const q = (sql: string) => ({ sql });

  it("allows single-statement SELECT / EXPLAIN", async () => {
    const p = await load("sql-database.yaml");
    expect(effect(p, "database", "query", q("SELECT id FROM users"))).toBe("allow");
    expect(effect(p, "database", "query", q("select id from users"))).toBe("allow");
    expect(effect(p, "database", "query", q("EXPLAIN SELECT * FROM users"))).toBe("allow");
    expect(effect(p, "database", "list_tables")).toBe("allow");
  });

  it("denies DROP / TRUNCATE / DELETE, multi-statements and EXPLAIN ANALYZE", async () => {
    const p = await load("sql-database.yaml");
    for (const sql of ["DROP TABLE users", "drop table users", "TRUNCATE users", "DELETE FROM users", "delete from users", "SELECT 1; DROP TABLE x"]) {
      expect(effect(p, "database", "query", q(sql)), sql).toBe("deny");
      expect(effect(p, "database", "execute", q(sql)), sql).toBe("deny");
    }
    expect(effect(p, "database", "query", q("EXPLAIN ANALYZE UPDATE users SET a = 1"))).toBe("deny");
    expect(effect(p, "database", "drop_table", { name: "users" })).toBe("deny");
  });

  it("puts other mutations behind approval and never lets them through query", async () => {
    const p = await load("sql-database.yaml");
    expect(effect(p, "database", "execute", q("UPDATE users SET a = 1 WHERE id = 2"))).toBe("require_approval");
    expect(effect(p, "database", "execute", q("INSERT INTO t VALUES (1)"))).toBe("require_approval");
    expect(effect(p, "database", "query", q("UPDATE users SET a = 1"))).toBe("deny");
    // Unusual casing is never silently run.
    expect(effect(p, "database", "query", q("dRoP TABLE users"))).toBe("deny");
    expect(effect(p, "database", "execute", q("dRoP TABLE users"))).toBe("require_approval");
  });
});

describe("github-guarded.yaml", () => {
  it("guards merge / push / delete in a clean session", async () => {
    const p = await load("github-guarded.yaml");
    expect(effect(p, "github", "get_file_contents", { path: "README.md" })).toBe("allow");
    expect(effect(p, "github", "merge_pull_request", { pull_number: 1 })).toBe("require_approval");
    expect(effect(p, "github", "push_files", { branch: "main", files: [] })).toBe("require_approval");
    expect(effect(p, "github", "push_files", { branch: "main", force: true })).toBe("deny");
    expect(effect(p, "github", "delete_branch", { branch: "main" })).toBe("deny");
    expect(effect(p, "github", "delete_repository")).toBe("deny");
  });

  it("issue / PR / fetch reads taint the session; a tainted session cannot merge or push", async () => {
    const p = await load("github-guarded.yaml");
    for (const [server, tool] of [["github", "get_issue"], ["github", "list_pull_requests"], ["github", "get_issue_comments"], ["fetch", "fetch"]] as const) {
      const d = evaluatePolicy(p, { server, tool, arguments: {} }, TRUSTED);
      expect(d.effect, tool).toBe("allow");
      expect(d.flow?.untrustedSource, tool).toBe(true);
    }
    expect(effect(p, "github", "get_file_contents", {}, TAINTED)).toBe("allow");
    expect(effect(p, "github", "merge_pull_request", { pull_number: 1 }, TAINTED)).toBe("deny");
    expect(effect(p, "github", "push_files", { branch: "main" }, TAINTED)).toBe("deny");
    expect(effect(p, "github", "add_issue_comment", { body: "hi" }, TAINTED)).toBe("require_approval");
  });
});
