import { execFile } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import Database from "better-sqlite3";
import { afterAll, describe, expect, it } from "vitest";
import { AuditLog } from "../src/audit/store.js";
import { CLI, FAKE, FILE_SERVER, ODD_SERVER, command, connect, newLog, outcome } from "./helpers.js";

const temp = mkdtempSync(path.join(tmpdir(), "mcpfw-audit-"));
afterAll(() => rmSync(temp, { recursive: true, force: true, maxRetries: 5 }));

/** Everything on disk for this log, including SQLite's side files. */
function rawLog(file: string): string {
  const name = path.basename(file);
  const files = readdirSync(path.dirname(file)).filter((f) => f === name || f.startsWith(`${name}-`));
  return files.map((f) => readFileSync(path.join(path.dirname(file), f), "latin1")).join("");
}
function rows(file: string) {
  const audit = AuditLog.openReadOnly(file);
  try {
    return audit.recent({ limit: 100 }).reverse();
  } finally {
    audit.close();
  }
}
function cli(args: string[]) {
  return new Promise<{ code: number; stdout: string; stderr: string }>((resolve) =>
    execFile(process.execPath, [CLI, ...args], (error, stdout, stderr) =>
      resolve({ code: typeof error?.code === "number" ? error.code : 0, stdout, stderr }),
    ),
  );
}
/** A client on the demo file server, behind the firewall, with its own folder and log. */
async function files(name: string) {
  const box = path.join(temp, name);
  mkdirSync(box);
  const log = newLog();
  const client = await connect(command([FILE_SERVER, box], true, [], undefined, log));
  return { box, log, client };
}

describe.concurrent("secrets", () => {
  it("in results reach neither the agent nor the log, for every kind of secret", async () => {
    const log = newLog();
    const client = await connect(command([ODD_SERVER, "normal", JSON.stringify(FAKE)], true, [], undefined, log));
    const seen: Record<string, unknown[]> = {};
    for (const kind of Object.keys(FAKE)) {
      seen[kind] = [];
      for (const as of ["result", "tool_error", "error"]) seen[kind].push(await outcome(client, "leak", { kind, as }));
    }
    const beforeClose = rawLog(log);
    await client.close();

    for (const [kind, secret] of Object.entries(FAKE)) {
      const needle = kind === "url-password" ? "fakepassword" : kind === "private-key" ? "RkFLRUZBS0U=" : secret;
      // Guard: the calls really ran and really carried something to redact.
      expect(seen[kind], kind).toMatchObject([
        { result: { isError: false } },
        { result: { isError: true } },
        { error: { code: -32602 } },
      ]);
      for (const item of seen[kind] ?? []) expect(JSON.stringify(item)).toContain(`[REDACTED:${kind}]`);
      for (const place of [JSON.stringify(seen), beforeClose, rawLog(log)]) {
        expect(place, kind).not.toContain(needle);
        expect(place, kind).not.toContain("plainfake");
      }
    }
    expect(rows(log)).toHaveLength(Object.keys(FAKE).length * 3);
  });

  it("blocks a secret in arguments and does not log it", async () => {
    const { box, log, client } = await files("args");
    const blocked = await outcome(client, "write_file", { path: "x.txt", content: FAKE["github-token"] });
    const marker = await outcome(client, "write_file", { path: "x.txt", content: "a=[REDACTED:jwt]" });
    await client.close();
    expect(JSON.stringify(blocked)).toContain("what looks like a secret (github-token)");
    expect(JSON.stringify(marker)).toContain("redaction marker");
    expect(readdirSync(box)).toEqual([]);
    expect(rawLog(log)).not.toContain(FAKE["github-token"]);
    expect(rows(log)[0]).toMatchObject({ decision: "deny", args: '{"path":"x.txt","content":"[REDACTED:github-token]"}' });
  });

  it("redacts what the server prints to stderr", async () => {
    const child = await new Promise<string>((resolve) => {
      const proc = execFile(process.execPath, command([ODD_SERVER, "normal", JSON.stringify(FAKE)], true), (_e, _out, stderr) => resolve(stderr));
      const send = (m: object) => proc.stdin?.write(`${JSON.stringify({ jsonrpc: "2.0", ...m })}\n`);
      const params = { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "raw", version: "1" } };
      send({ id: 1, method: "initialize", params });
      send({ method: "notifications/initialized" });
      send({ id: 2, method: "tools/call", params: { name: "leak", arguments: { kind: "jwt" } } });
      proc.stdout?.on("data", (d: string) => String(d).includes('"id":2') && setTimeout(() => proc.stdin?.end(), 200));
    });
    expect(child).toContain("server log: [REDACTED:jwt]");
    expect(child).not.toContain(FAKE.jwt);
  });
});

describe.concurrent("audit log", () => {
  it("records every decision with its details", async () => {
    const { log, client } = await files("records");
    await outcome(client, "write_file", { path: "a.txt", content: "hi" });
    await outcome(client, "read_file", { path: "missing.txt" });
    await client.close();
    const [first, second] = rows(log);
    expect(first).toMatchObject({ tool: "write_file", args: '{"path":"a.txt","content":"hi"}', decision: "allow", rule: "everything", error: null });
    expect(first?.time).toMatch(/^\d{4}-\d\d-\d\dT.*Z$/);
    expect(first?.latency_ms).toBeGreaterThan(0);
    expect(second?.error).toMatch(/^tool error: /);
    expect(second?.session).toBe(first?.session);
  });

  it("blocks the call when the decision cannot be written", async () => {
    const { box, log, client } = await files("no-insert");
    const db = new Database(log);
    db.exec("CREATE TRIGGER t BEFORE INSERT ON decisions BEGIN SELECT RAISE(ABORT, 'disk full'); END");
    const result = await outcome(client, "write_file", { path: "a.txt", content: "hi" });
    expect(JSON.stringify(result)).toContain("could not be logged");
    expect(readdirSync(box)).toEqual([]);
    // The failure left nothing unlogged, so calls work again once the log does.
    db.exec("DROP TRIGGER t");
    db.close();
    expect((await outcome(client, "write_file", { path: "a.txt", content: "hi" })).result?.isError).toBeFalsy();
    await client.close();
  });

  it("withholds the result and stops everything when an outcome cannot be written", async () => {
    const { box, log, client } = await files("no-update");
    writeFileSync(path.join(box, "a.txt"), "contents");
    const db = new Database(log);
    db.exec("CREATE TRIGGER t BEFORE UPDATE ON decisions BEGIN SELECT RAISE(ABORT, 'disk full'); END");
    const first = await outcome(client, "read_file", { path: "a.txt" });
    expect(first.error?.message).toContain("could not be logged");
    expect(JSON.stringify(first)).not.toContain("contents");
    db.exec("DROP TRIGGER t");
    db.close();
    expect(JSON.stringify(await outcome(client, "write_file", { path: "b.txt", content: "" }))).toContain("audit log is not working");
    expect(readdirSync(box)).toEqual(["a.txt"]);
    await client.close();
    expect(rows(log)).toMatchObject([{ tool: "read_file", latency_ms: null }]);
  });

  it("refuses to start with an unusable log, or one inside base_dir", async () => {
    const policy = path.join(temp, "start.yaml");
    writeFileSync(policy, "version: 1\nbase_dir: .\nrules:\n  - { id: a, tool: '*', action: allow }\n");
    const notDb = path.join(tmpdir(), `mcpfw-notdb-${process.pid}.txt`);
    writeFileSync(notDb, "this is not a database".repeat(100));
    const inside = path.join(temp, "inside.db");
    const never = path.join(temp, "never");
    const start = (log: string) => cli(["--policy", policy, "--log", log, "--", process.execPath, FILE_SERVER, never]);
    const [a, b] = await Promise.all([start(notDb), start(inside)]);
    rmSync(notDb);
    expect(a).toMatchObject({ code: 1, stdout: "" });
    expect(b).toMatchObject({ code: 1, stdout: "" });
    expect(b.stderr).toContain("outside the policy's base_dir");
    expect(existsSync(inside)).toBe(false);
    expect(existsSync(never)).toBe(false);
  });

  it("shortens huge arguments only after redacting them", () => {
    const file = newLog();
    const audit = AuditLog.open(file);
    // The secret straddles the cut-off point.
    audit.begin({ session: "s", tool: "t", args: { c: "x".repeat(19_980) + " " + FAKE["github-token"] + "y ".repeat(500) }, decision: "allow", rule: null, reason: null });
    audit.close();
    expect(rawLog(file)).not.toContain("ghp_");
    expect(rows(file)[0]?.args).toMatch(/more characters\]$/);
  });
});

describe("log command", () => {
  const file = newLog();
  const audit = AuditLog.open(file);
  const add = (tool: string, decision: string, session: string) =>
    audit.finish(audit.begin({ session, tool, args: { n: 1 }, decision, rule: null, reason: null }), 1.5, null);
  add("read_file", "allow", "one");
  add("read_dir", "deny", "one");
  add("evil\u001b[2J\u009b\n\u202etool", "deny", "two");
  audit.close();
  const tools = async (...args: string[]) => {
    const { stdout } = await cli(["log", "--log", file, "--json", ...args]);
    return stdout.trim().split("\n").map((line) => JSON.parse(line.replaceAll(/\\u\{(\w+)\}/g, "?")).tool as string);
  };

  it.concurrent("filters by tool, decision, session and limit", async ({ expect }) => {
    const [pattern, deny, one, last] = await Promise.all([
      tools("--tool", "read_*"), tools("--decision", "deny", "--session", "one"), tools("--session", "one"), tools("--limit", "1"),
    ]);
    expect(pattern).toEqual(["read_file", "read_dir"]);
    expect(deny).toEqual(["read_dir"]);
    expect(one).toEqual(["read_file", "read_dir"]);
    expect(last).toHaveLength(1);
    expect(last[0]).toMatch(/^evil/);
  });
  it.concurrent("prints hostile tool names harmlessly", async ({ expect }) => {
    const { stdout } = await cli(["log", "--log", file]);
    expect(stdout).toContain("DENY");
    expect(stdout.replaceAll("\n", "")).not.toMatch(/[\p{Cc}\p{Cf}]/u);
    expect(stdout.split("\n").filter((l) => l.startsWith("tool"))).toEqual([]);
  });
  it.concurrent.each([[["--log", "does-not-exist.db"]], [["--limit", "0"]], [["--decision", "maybe"]], [["--bogus"]]])(
    "rejects %j",
    async (args) => {
      const { code, stderr } = await cli(["log", ...args]);
      expect(code).toBe(1);
      expect(stderr).toContain("Usage:");
    },
  );
});
