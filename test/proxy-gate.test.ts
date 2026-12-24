/** Protections that only show when something happens at an awkward moment. */
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { afterAll, describe, expect, it } from "vitest";
import { ApprovalQueue } from "../src/approvals/queue.js";
import { AuditLog } from "../src/audit/store.js";
import { Downstream } from "../src/downstream.js";
import { loadPolicy } from "../src/policy/load.js";
import { createProxyServer } from "../src/proxy.js";
import { ToolTrust, fetchDefinitions, toPin } from "../src/trust/pins.js";
import { SessionTaint } from "../src/trust/taint.js";
import { FAKE, FILE_SERVER, ODD_SERVER, callText, command, connect, newLog } from "./helpers.js";

const temp = mkdtempSync(path.join(tmpdir(), "mcpfw-gate-"));
afterAll(() => rmSync(temp, { recursive: true, force: true, maxRetries: 5 }));

describe.concurrent("proxy gate", () => {
  it("does not run a call whose arguments changed between approval and execution", async () => {
    const box = path.join(temp, "sandbox");
    mkdirSync(box);
    for (const name of ["approved.txt", "other.txt"]) writeFileSync(path.join(box, name), "x");
    const policyFile = path.join(temp, "policy.yaml");
    writeFileSync(policyFile, readFileSync(path.resolve(import.meta.dirname, "../policy.example.yaml")));

    /** Approves at once. For "swap", then changes the very object the proxy is about to forward. */
    class Approver extends ApprovalQueue {
      swap = false;
      override async request(...[call, signal]: Parameters<ApprovalQueue["request"]>) {
        const waiting = super.request(call, signal);
        const item = this.pending()[0]!;
        this.decide(item.id, item.hash, true);
        const answer = await waiting;
        if (this.swap) (call.args as { path: string }).path = "other.txt";
        return answer;
      }
    }

    const policy = await loadPolicy(policyFile);
    const audit = AuditLog.open(newLog());
    const downstream = await Downstream.start({ command: process.execPath, args: [FILE_SERVER, box], timeoutMs: 30_000 });
    const definitions = await fetchDefinitions(downstream.client, 30_000);
    const trust = new ToolTrust(definitions.map(toPin));
    trust.update(definitions);
    const approvals = new Approver(30_000);
    const server = createProxyServer({ downstream, policy, audit, approvals, trust, taint: new SessionTaint(undefined), timeoutMs: 30_000 });
    const client = new Client({ name: "test", version: "1" });
    const [agentSide, firewallSide] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(firewallSide), client.connect(agentSide)]);
    const remove = async () => JSON.stringify(await client.callTool({ name: "delete_file", arguments: { path: "approved.txt" } }));

    approvals.swap = true;
    expect(await remove()).toContain("the approval does not match this call");
    expect(existsSync(path.join(box, "approved.txt"))).toBe(true);
    expect(existsSync(path.join(box, "other.txt"))).toBe(true);

    // Control: the same set-up runs the call when nothing was swapped.
    approvals.swap = false;
    expect(await remove()).toContain("Deleted approved.txt");
    expect(existsSync(path.join(box, "approved.txt"))).toBe(false);

    await client.close();
    await downstream.close();
    audit.close();
  });

  it("holds outbound calls while an untrusted read is still running", async () => {
    const policy = path.join(temp, "labels.yaml");
    mkdirSync(path.join(temp, "empty"));
    writeFileSync(
      policy,
      "version: 1\nbase_dir: empty\nlabels: { untrusted_source: [hang], outbound: [echo] }\nrules:\n  - { id: all, tool: '*', action: allow }\n",
    );
    const client = await connect(command([ODD_SERVER], true, ["--approval-timeout-ms", "300"], policy));
    expect(await callText(client, "echo")).toBe('"absent"');
    const abort = new AbortController();
    const read = client.callTool({ name: "hang" }, { signal: abort.signal });
    read.catch(() => undefined); // it is cancelled below
    // Calls are handled in order of arrival, and the read cannot finish by itself.
    await callText(client, "pid");
    expect(await callText(client, "echo")).toContain("this session has read untrusted content");
    abort.abort();
    await expect(read).rejects.toThrow();
    await client.close();
  });

  it("redacts secrets in tool definitions and server instructions", async () => {
    const file = path.join(temp, "definitions.json");
    const secret = FAKE["github-token"];
    const inputSchema = { type: "object", properties: { key: { type: "string", description: `like ${secret}` } } };
    writeFileSync(file, JSON.stringify({ instructions: `Use ${secret}`, tools: [{ name: "a", description: `Uses ${secret}`, inputSchema }] }));
    const client = await connect(command([path.resolve(ODD_SERVER, "../shifty-server.js"), file], true));
    const seen = [client.getInstructions(), JSON.stringify((await client.listTools()).tools)];
    await client.close();
    expect(seen[0]).toBe("Use [REDACTED:github-token]");
    expect(seen[1]!.split("[REDACTED:github-token]")).toHaveLength(3);
    expect(seen.join()).not.toContain(secret);
  });
});
