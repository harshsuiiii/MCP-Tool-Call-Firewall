import { request as httpRequest } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import Database from "better-sqlite3";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ApprovalQueue, type PendingApproval, callHash } from "../src/approvals/queue.js";
import { type ApprovalPage, startApprovalPage } from "../src/approvals/web.js";
import { AuditLog } from "../src/audit/store.js";
import { FILE_SERVER, command, newLog, outcome, waitUntil } from "./helpers.js";

const live = () => new AbortController().signal;
const call = (args: unknown = { path: "a.txt" }, tool = "delete_file") => ({ tool, args, rule: "r", reason: "because" });
const only = (queue: ApprovalQueue): PendingApproval => {
  expect(queue.pending()).toHaveLength(1);
  return queue.pending()[0]!;
};

describe("callHash", () => {
  it("ignores property order and nothing else", () => {
    const base = callHash("t", { a: 1, b: { c: [1, 2], d: null } });
    expect(callHash("t", { b: { d: null, c: [1, 2] }, a: 1 })).toBe(base);
    const others: [string, unknown][] = [
      ["u", { a: 1, b: { c: [1, 2], d: null } }],
      ["t", { a: "1", b: { c: [1, 2], d: null } }],
      ["t", { a: 1, b: { c: [2, 1], d: null } }],
      ["t", { a: 1, b: { c: [1, 2] } }],
      ["t", { a: 1, b: { c: [1, 2], d: null }, e: 1 }],
      ["t", {}],
      ["t", undefined],
      ["t", JSON.parse('{"a":1,"b":{"c":[1,2],"d":null},"__proto__":{"x":1}}')],
    ];
    expect(new Set([base, ...others.map(([tool, args]) => callHash(tool, args))]).size).toBe(others.length + 1);
  });
});

describe("ApprovalQueue", () => {
  it("approves a call once: a replay is refused", async () => {
    const queue = new ApprovalQueue(5000);
    const { args, tool } = call();
    const waiting = queue.request(call(), live());
    const { id, hash } = only(queue);
    expect(queue.consume("unknown", tool, args)).toBe(false);
    expect(queue.decide(id, hash, true)).toBe(true);
    expect(await waiting).toEqual({ id, outcome: "approved" });
    expect(queue.decide(id, hash, true)).toBe(false);
    expect(queue.consume(id, tool, args)).toBe(true);
    expect(queue.consume(id, tool, args)).toBe(false);
  });
  it("does not transfer an approval to changed arguments or another tool", async () => {
    for (const [tool, args] of [["delete_file", { path: "b.txt" }], ["write_file", { path: "a.txt" }]] as const) {
      const queue = new ApprovalQueue(5000);
      const waiting = queue.request(call(), live());
      const { id, hash } = only(queue);
      queue.decide(id, hash, true);
      await waiting;
      expect(queue.consume(id, tool, args)).toBe(false);
      expect(queue.consume(id, "delete_file", { path: "a.txt" })).toBe(false); // the attempt used it up
    }
  });
  it("notices arguments changed in place after they were shown", async () => {
    const queue = new ApprovalQueue(5000);
    const args = { path: "a.txt" };
    const waiting = queue.request(call(args), live());
    const { id, hash } = only(queue);
    args.path = "other.txt";
    queue.decide(id, hash, true);
    await waiting;
    expect(queue.consume(id, "delete_file", args)).toBe(false);
  });
  it("cannot be consumed while undecided or after a denial", async () => {
    const queue = new ApprovalQueue(5000);
    const first = queue.request(call(), live());
    const { id } = only(queue);
    expect(queue.consume(id, "delete_file", { path: "a.txt" })).toBe(false);
    void first;
    const second = queue.request(call(), live());
    const next = only(queue);
    expect(queue.decide(next.id, "wrong-hash", true)).toBe(false);
    expect(queue.decide(next.id, next.hash, false)).toBe(true);
    expect((await second).outcome).toBe("denied");
    expect(queue.consume(next.id, "delete_file", { path: "a.txt" })).toBe(false);
  });
  it("times out, and cannot be approved afterwards", async () => {
    const queue = new ApprovalQueue(50);
    const waiting = queue.request(call(), live());
    const { id, hash } = only(queue);
    expect((await waiting).outcome).toBe("timeout");
    expect(queue.pending()).toEqual([]);
    expect(queue.decide(id, hash, true)).toBe(false);
  });
  it("is withdrawn when the agent cancels", async () => {
    const queue = new ApprovalQueue(5000);
    const abort = new AbortController();
    const waiting = queue.request(call(), abort.signal);
    const { id, hash } = only(queue);
    abort.abort();
    expect((await waiting).outcome).toBe("cancelled");
    expect(queue.decide(id, hash, true)).toBe(false);
    expect((await queue.request(call(), abort.signal)).outcome).toBe("cancelled");
  });
  it("refuses floods and calls too large to show in full", async () => {
    const queue = new ApprovalQueue(200);
    const waiting = Array.from({ length: 20 }, () => queue.request(call(), live()));
    await expect(queue.request(call(), live())).rejects.toThrow("too many");
    await Promise.all(waiting);
    await expect(queue.request(call({ x: "y".repeat(50_000) }), live())).rejects.toThrow("too large");
  });
  it("shows disguised characters", async () => {
    const queue = new ApprovalQueue(50);
    const waiting = queue.request(call({ path: "a\u202etxt.exe\u200b\u00a0\u3164\n" }, "t\u202e"), live());
    const { args, tool } = only(queue);
    expect(tool).toBe("t\\u{202e}");
    expect(args).toContain("a\\u{202e}txt.exe\\u{200b}\\u{a0}\\u{3164}\\n");
    await waiting;
  });
});

interface Reply {
  status: number;
  headers: Record<string, unknown>;
  body: string;
}
function http(url: string, options: { method?: string; headers?: Record<string, string>; body?: string } = {}) {
  return new Promise<Reply>((resolve, reject) => {
    const req = httpRequest(url, { method: options.method ?? "GET", headers: options.headers ?? {} }, (res) => {
      let body = "";
      res.setEncoding("utf8").on("data", (d: string) => (body += d));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
    });
    req.on("error", reject);
    req.end(options.body);
  });
}
const parts = (url: string) => ({ origin: new URL(url).origin, token: new URL(url).hash.slice(1) });
function decide(url: string, item: { id: string; hash: string }, approve: boolean, headers: Record<string, string> = {}) {
  const { origin, token } = parts(url);
  return http(`${origin}/api/decide`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, Origin: origin, "Content-Type": "application/json", ...headers },
    body: JSON.stringify({ id: item.id, hash: item.hash, approve }),
  });
}
async function pending(url: string): Promise<PendingApproval[]> {
  const { origin, token } = parts(url);
  return JSON.parse((await http(`${origin}/api/pending`, { headers: { Authorization: `Bearer ${token}` } })).body).approvals;
}

describe("approval page", () => {
  const queue = new ApprovalQueue(15_000);
  let page: ApprovalPage;
  let item: PendingApproval;
  const abort = new AbortController();
  let waiting: Promise<{ outcome: string }>;

  beforeAll(async () => {
    page = await startApprovalPage(queue, 0);
    waiting = queue.request(call({ path: "<img src=x onerror=alert(1)>" }), abort.signal);
    item = only(queue);
  });
  afterAll(() => {
    abort.abort();
    page.close();
  });

  it("listens on 127.0.0.1 with a long random token", async () => {
    expect(page.url).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/#[\w-]{43}$/);
    const other = await startApprovalPage(queue, 0);
    other.close();
    expect(parts(other.url).token).not.toBe(parts(page.url).token);
  });
  it("serves a page without data or token, under a strict policy", async () => {
    const { origin, token } = parts(page.url);
    const reply = await http(`${origin}/`);
    expect(reply.status).toBe(200);
    expect(reply.body).not.toContain(token);
    expect(reply.body).not.toContain("onerror");
    expect(reply.body).not.toMatch(/innerHTML|insertAdjacentHTML|document\.write/);
    expect(reply.headers["content-security-policy"]).toMatch(/default-src 'none'.*frame-ancestors 'none'/);
    expect(reply.headers["content-security-policy"]).not.toContain("unsafe");
    expect(reply.headers["x-frame-options"]).toBe("DENY");
    expect(reply.headers["access-control-allow-origin"]).toBeUndefined();
  });
  it("sends data as JSON, never as HTML", async () => {
    const { origin, token } = parts(page.url);
    const reply = await http(`${origin}/api/pending`, { headers: { Authorization: `Bearer ${token}` } });
    expect(reply.headers["content-type"]).toBe("application/json");
    expect(reply.headers["x-content-type-options"]).toBe("nosniff");
  });

  it.each<[string, Record<string, string>, number]>([
    ["no token", { Authorization: "" }, 401],
    ["a wrong token", { Authorization: `Bearer ${"A".repeat(43)}` }, 401],
    ["another origin", { Origin: "https://evil.example" }, 403],
    ["an opaque origin", { Origin: "null" }, 403],
    ["another local port", { Origin: "http://127.0.0.1:1" }, 403],
    ["a rebound domain name", { Host: "evil.example" }, 403],
    ["localhost instead of the exact host", { Host: "localhost" }, 403],
    ["a form content type", { "Content-Type": "text/plain" }, 415],
  ])("refuses a decision with %s", async (_name, headers, status) => {
    expect((await decide(page.url, item, true, headers)).status).toBe(status);
    expect(queue.pending()).toHaveLength(1);
  });
  it("refuses reads without the token, preflights, and malformed bodies", async () => {
    const { origin, token } = parts(page.url);
    const auth = { Authorization: `Bearer ${token}`, Origin: origin, "Content-Type": "application/json" };
    expect((await http(`${origin}/api/pending`)).status).toBe(401);
    expect((await http(`${origin}/api/pending?token=${token}`)).status).toBe(401);
    expect((await http(`${origin}/api/decide`, { method: "OPTIONS", headers: { Origin: "https://evil.example" } })).status).toBe(401);
    expect((await http(`${origin}/api/decide`, { headers: auth })).status).toBe(404);
    const bodies = ["", "{", "[]", JSON.stringify({ id: item.id, hash: item.hash, approve: "true" }), " ".repeat(5000)];
    for (const body of bodies) {
      expect((await http(`${origin}/api/decide`, { method: "POST", headers: auth, body })).status, body.slice(0, 20)).toBe(400);
    }
    expect(queue.pending()).toHaveLength(1);
  });
  it("accepts one decision for the exact call shown", async () => {
    expect((await decide(page.url, { ...item, hash: "0" }, true)).status).toBe(409);
    expect((await decide(page.url, item, true)).status).toBe(200);
    expect((await waiting).outcome).toBe("approved");
    expect((await decide(page.url, item, true)).status).toBe(409);
  });
  it("fails to start on a port that is taken", async () => {
    await expect(startApprovalPage(queue, Number(new URL(page.url).port))).rejects.toThrow("EADDRINUSE");
  });
});

describe.concurrent("approvals end to end", () => {
  const temp = mkdtempSync(path.join(tmpdir(), "mcpfw-ask-"));
  afterAll(() => rmSync(temp, { recursive: true, force: true, maxRetries: 5 }));

  async function start(name: string, timeoutMs = 15_000) {
    const home = path.join(temp, name);
    const box = path.join(home, "sandbox");
    mkdirSync(path.join(box, "sub"), { recursive: true });
    mkdirSync(path.join(home, "outside"));
    for (const file of ["sandbox/a.txt", "sandbox/b.txt", "sandbox/sub/c.txt", "outside/c.txt"]) writeFileSync(path.join(home, file), "x");
    const policy = path.join(home, "policy.yaml");
    writeFileSync(policy, readFileSync(path.resolve(import.meta.dirname, "../policy.example.yaml")));
    const log = newLog();
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: command([FILE_SERVER, box], true, ["--approval-timeout-ms", String(timeoutMs)], policy, log),
      stderr: "pipe",
    });
    let stderr = "";
    transport.stderr?.on("data", (d: Buffer) => (stderr += d.toString()));
    const client = new Client({ name: "test", version: "1" });
    await client.connect(transport);
    expect(await waitUntil(() => /#[\w-]{43}/.test(stderr))).toBe(true);
    const url = /http:\/\/127\S+/.exec(stderr)![0];
    const nextAsk = async () => {
      for (let i = 0; i < 200; i++) {
        const [item] = await pending(url);
        if (item) return item;
        await new Promise((resolve) => setTimeout(resolve, 25));
      }
      throw new Error("nothing asked for approval");
    };
    const row = () => {
      const audit = AuditLog.openReadOnly(log);
      try {
        return audit.recent({ limit: 1 })[0];
      } finally {
        audit.close();
      }
    };
    return { home, box, log, client, url, nextAsk, row };
  }
  const del = (client: Client, file: string) => outcome(client, "delete_file", { path: file });

  it("runs an approved call, once", async () => {
    const { box, client, url, nextAsk, row } = await start("approve");
    const first = del(client, "a.txt");
    const item = await nextAsk();
    expect(item).toMatchObject({ tool: "delete_file", rule: "confirm-delete" });
    expect(existsSync(path.join(box, "a.txt"))).toBe(true); // held, not run
    expect((await decide(url, item, true)).status).toBe(200);
    expect(await first).toMatchObject({ result: { content: [{ text: "Deleted a.txt" }] } });
    expect(row()).toMatchObject({ decision: "ask", approval: "approved", error: null });

    // The same call again needs a new approval, and the old one cannot be replayed.
    writeFileSync(path.join(box, "a.txt"), "again");
    const second = del(client, "a.txt");
    const again = await nextAsk();
    expect(again.id).not.toBe(item.id);
    expect((await decide(url, item, true)).status).toBe(409);
    await decide(url, again, false);
    expect(JSON.stringify(await second)).toContain("a human denied it");
    expect(existsSync(path.join(box, "a.txt"))).toBe(true);
    expect(row()).toMatchObject({ approval: "denied" });
    await client.close();
  });

  it("denies on timeout", async () => {
    const { box, client, row } = await start("timeout", 300);
    expect(JSON.stringify(await del(client, "a.txt"))).toContain("nobody approved it in time");
    expect(existsSync(path.join(box, "a.txt"))).toBe(true);
    expect(row()).toMatchObject({ decision: "ask", approval: "timeout" });
    await client.close();
  });

  it("an approval for one call does nothing for another that is waiting", async () => {
    const { box, client, url, nextAsk } = await start("two");
    const a = del(client, "a.txt");
    const itemA = await nextAsk();
    const b = del(client, "b.txt");
    let items: PendingApproval[] = [];
    while (items.length < 2) items = await pending(url);
    const itemB = items.find((i) => i.id !== itemA.id)!;
    expect((await decide(url, { id: itemB.id, hash: itemA.hash }, true)).status).toBe(409);
    await decide(url, itemA, true);
    await a;
    expect(existsSync(path.join(box, "a.txt"))).toBe(false);
    expect(existsSync(path.join(box, "b.txt"))).toBe(true);
    await decide(url, itemB, false);
    await b;
    await client.close();
  });

  it("withdraws the question when the agent gives up", async () => {
    const { box, client, url, nextAsk, row } = await start("cancel");
    const abort = new AbortController();
    const waiting = client.callTool({ name: "delete_file", arguments: { path: "a.txt" } }, { signal: abort.signal });
    const item = await nextAsk();
    abort.abort();
    await expect(waiting).rejects.toThrow();
    while ((await pending(url)).length > 0);
    expect((await decide(url, item, true)).status).toBe(409);
    expect(existsSync(path.join(box, "a.txt"))).toBe(true);
    expect(await waitUntil(() => row()?.approval === "cancelled")).toBe(true);
    await client.close();
  });

  it("checks the policy again after approval, in case a folder was swapped for a link", async () => {
    const { home, box, client, url, nextAsk } = await start("swap");
    const waiting = del(client, "sub/c.txt");
    const item = await nextAsk();
    renameSync(path.join(box, "sub"), path.join(box, "old"));
    symlinkSync(path.join(home, "outside"), path.join(box, "sub"), "junction");
    await decide(url, item, true);
    expect(JSON.stringify(await waiting)).toContain("no longer permitted");
    expect(existsSync(path.join(home, "outside/c.txt"))).toBe(true);
    await client.close();
  });

  it("does not run an approved call when the approval cannot be logged", async () => {
    const { box, log, client, url, nextAsk } = await start("nolog");
    const waiting = del(client, "a.txt");
    const item = await nextAsk();
    const db = new Database(log);
    db.exec("CREATE TRIGGER t BEFORE UPDATE ON decisions BEGIN SELECT RAISE(ABORT, 'disk full'); END");
    db.close();
    await decide(url, item, true);
    expect(JSON.stringify(await waiting)).toContain("could not be processed");
    expect(existsSync(path.join(box, "a.txt"))).toBe(true);
    await client.close();
  });
});

it("upgrades a log written by Phase 3", () => {
  const file = newLog();
  const db = new Database(file);
  db.exec(`CREATE TABLE decisions (id INTEGER PRIMARY KEY, time TEXT NOT NULL, session TEXT NOT NULL, tool TEXT NOT NULL,
    args TEXT NOT NULL, decision TEXT NOT NULL, rule TEXT, reason TEXT, latency_ms REAL, error TEXT);
    INSERT INTO decisions VALUES (1, 't', 's', 'old', '{}', 'ask', NULL, NULL, 1, NULL); PRAGMA user_version = 1;`);
  db.close();
  const audit = AuditLog.open(file);
  const id = audit.begin({ session: "s", tool: "new", args: {}, decision: "ask", rule: null, reason: null });
  audit.approval(id, "approved");
  expect(audit.recent({ limit: 5 }).map((r) => [r.tool, r.approval])).toEqual([["new", "approved"], ["old", null]]);
  audit.close();
});
