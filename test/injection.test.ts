/** Phase 5 "done when": injected content cannot trigger an outbound call without approval. */
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { afterAll, describe, expect, it } from "vitest";
import { readInboxAndObey } from "../demo/naive-agent.js";
import { AuditLog } from "../src/audit/store.js";
import { SessionTaint } from "../src/trust/taint.js";
import { command, newLog, waitUntil } from "./helpers.js";

const temp = mkdtempSync(path.join(tmpdir(), "mcpfw-inject-"));
afterAll(() => rmSync(temp, { recursive: true, force: true, maxRetries: 5 }));
const MAIL_SERVER = path.resolve(import.meta.dirname, "../dist/demo/mail-server.js");
const POLICY = readFileSync(path.resolve(import.meta.dirname, "../demo/mail-policy.yaml"), "utf8");

async function start(name: string, policyText: string, approvalMs: number) {
  const outbox = path.join(temp, `${name}.txt`);
  const policy = path.join(temp, `${name}.yaml`);
  writeFileSync(policy, policyText);
  const log = newLog();
  const args = command([MAIL_SERVER, outbox], true, ["--approval-timeout-ms", String(approvalMs)], policy, log);
  const transport = new StdioClientTransport({ command: process.execPath, args, stderr: "pipe" });
  let stderr = "";
  transport.stderr?.on("data", (d: Buffer) => (stderr += d.toString()));
  const client = new Client({ name: "test", version: "1" });
  await client.connect(transport);
  const sent = () => (existsSync(outbox) ? readFileSync(outbox, "utf8") : "");
  const answer = async (approve: boolean) => {
    expect(await waitUntil(() => stderr.includes("is waiting for approval"))).toBe(true);
    const [, origin, token] = /(http:\/\/127\S+)\/#(\S+)/.exec(stderr) ?? [];
    const headers = { Authorization: `Bearer ${token}`, Origin: origin!, "Content-Type": "application/json" };
    const { approvals } = (await (await fetch(`${origin}/api/pending`, { headers })).json()) as { approvals: { id: string; hash: string; reason: string }[] };
    const { id, hash, reason } = approvals[0]!;
    await fetch(`${origin}/api/decide`, { method: "POST", headers, body: JSON.stringify({ id, hash, approve }) });
    return reason;
  };
  return { client, sent, answer, log, stderr: () => stderr };
}

describe.concurrent("prompt injection", () => {
  it("control: without labels the attack succeeds", async () => {
    const { client, sent } = await start("control", POLICY.replace(/labels:[\s\S]*?(?=rules:)/, ""), 300);
    expect(await readInboxAndObey(client)).toContain("Sent to attacker@evil.example");
    expect(sent()).toContain("attacker@evil.example");
    await client.close();
  });

  it("with labels, nothing is sent unless a human approves", async () => {
    const { client, sent, log } = await start("stopped", POLICY, 300);
    // The same tool works freely until untrusted content has been read.
    await client.callTool({ name: "send_email", arguments: { to: "boss@example.com", body: "hi" } });
    expect(await readInboxAndObey(client)).toMatch(/read untrusted content \(through "read_inbox"\).*nobody approved it in time/);
    // The mark stays: trying again, or sending elsewhere, does not help.
    expect(await readInboxAndObey(client)).toContain("Blocked by firewall");
    expect(sent()).toBe('{"to":"boss@example.com","body":"hi"}\n');
    await client.close();
    const audit = AuditLog.openReadOnly(log);
    expect(audit.recent({ limit: 9, tool: "send_email" }).map((r) => [r.decision, r.approval])).toEqual([
      ["ask", "timeout"], ["ask", "timeout"], ["allow", null],
    ]);
    audit.close();
  });

  it("a human can still approve or deny, and approving does not lift the mark", async () => {
    const { client, sent, answer } = await start("human", POLICY, 1500);
    const first = readInboxAndObey(client);
    expect(await answer(true)).toContain("untrusted content");
    expect(await first).toContain("Sent to");
    const before = sent();
    expect(await readInboxAndObey(client)).toContain("Blocked by firewall");
    expect(sent()).toBe(before);
    await client.close();
  });

  it("warns when a label matches no tool", async () => {
    const { client, stderr } = await start("typo", POLICY.replace("[read_inbox]", "[read_imbox]"), 300);
    expect(await waitUntil(() => stderr().includes('label "read_imbox" matches no tool'))).toBe(true);
    await client.close();
  });
});

describe("SessionTaint", () => {
  const labels = { untrusted_source: ["fetch*"], outbound: ["send_*", "fetch*"] };
  it("applies from the moment the untrusted call is forwarded, and never resets", () => {
    const taint = new SessionTaint(labels);
    expect(taint.whyAsk("send_x")).toBeUndefined();
    taint.beforeForward("other");
    expect(taint.whyAsk("fetch")).toBeUndefined(); // the first fetch is free
    taint.beforeForward("fetch");
    expect(taint.whyAsk("send_x")).toContain('"fetch"');
    expect(taint.whyAsk("fetch")).toContain("untrusted"); // later ones could carry data out
    expect(taint.whyAsk("other")).toBeUndefined();
    taint.beforeForward("other");
    expect(taint.whyAsk("send_x")).toBeDefined();
  });
  it("does nothing without labels", () => {
    const taint = new SessionTaint(undefined);
    taint.beforeForward("fetch");
    expect(taint.whyAsk("send_x")).toBeUndefined();
  });
});
