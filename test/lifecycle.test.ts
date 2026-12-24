import { spawn } from "node:child_process";
import { once } from "node:events";
import { describe, expect, it } from "vitest";
import { ALLOW_ALL, CLI, ODD_SERVER, callText, command, connect, isRunning, newLog, outcome, waitUntil } from "./helpers.js";

const odd = (mode?: string, flags?: string[]) => command(mode ? [ODD_SERVER, mode] : [ODD_SERVER], true, flags);

/** Runs the firewall without an MCP client, to see its raw streams and exit code. */
function raw(args: string[]) {
  const child = spawn(process.execPath, args, { stdio: "pipe" });
  const out = { stdout: "", stderr: "" };
  child.stdout.setEncoding("utf8").on("data", (d: string) => (out.stdout += d));
  child.stderr.setEncoding("utf8").on("data", (d: string) => (out.stderr += d));
  const exited = once(child, "close").then(([code]) => code as number | null);
  return { child, out, exited };
}

async function rawWithPid(args: string[]) {
  const proc = raw(args);
  const send = (m: object) => proc.child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", ...m })}\n`);
  send({
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "raw", version: "1" } },
  });
  send({ method: "notifications/initialized" });
  send({ id: 2, method: "tools/call", params: { name: "pid" } });
  expect(await waitUntil(() => proc.out.stdout.includes('"id":2'), 45_000)).toBe(true);
  const messages = proc.out.stdout.trim().split("\n").map((line) => JSON.parse(line));
  const pid = Number(messages.find((m) => m.id === 2).result.content[0].text);
  return { ...proc, pid, messages };
}

describe.concurrent("crashes", () => {
  it("without restarts, answers the in-flight call with an error, then refuses later calls", async () => {
    const client = await connect(odd(undefined, ["--max-restarts", "0"]));
    try {
      expect((await outcome(client, "crash")).error?.message).toContain("exited before answering");
      expect((await outcome(client, "echo", {})).error?.message).toContain("not running");
      await expect(client.listTools()).rejects.toThrow("not running");
    } finally {
      await client.close();
    }
  });

  it.each([
    ["exits at once", [CLI, "--policy", ALLOW_ALL, "--log", newLog(), "--trust-file", newLog(), "--", process.execPath, ODD_SERVER, "exit-at-start"]],
    ["does not exist", [CLI, "--policy", ALLOW_ALL, "--log", newLog(), "--trust-file", newLog(), "--", "no-such-command-mcpfw"]],
    ["never answers", [CLI, "--policy", ALLOW_ALL, "--log", newLog(), "--trust-file", newLog(), "--timeout-ms", "500", "--", process.execPath, ODD_SERVER, "silent"]],
  ])("exits with code 1 when the server %s", async (_name, args) => {
    const { exited, out } = raw(args);
    expect(await exited).toBe(1);
    expect(out.stderr).toContain("could not start the MCP server");
    expect(out.stdout).toBe("");
  });
});

describe.concurrent("timeouts and cancellation", () => {
  it("fails a hung call, cancels it downstream, and keeps working", async () => {
    const client = await connect(odd(undefined, ["--timeout-ms", "8000"]));
    try {
      expect((await outcome(client, "hang")).error?.message).toContain("did not answer within 8000 ms");
      expect(await callText(client, "was_cancelled")).toBe("true");
    } finally {
      await client.close();
    }
  });

  it("passes the agent's own cancellation to the server", async () => {
    const client = await connect(odd());
    try {
      const abort = new AbortController();
      const call = client.callTool({ name: "hang" }, { signal: abort.signal });
      setTimeout(() => abort.abort(), 200);
      await expect(call).rejects.toThrow();
      expect(await callText(client, "was_cancelled")).toBe("true");
    } finally {
      await client.close();
    }
  });
});

describe.concurrent("shutdown", () => {
  it("stops the server and exits 0 when the agent disconnects; stdout is pure MCP", async () => {
    const { child, exited, pid, messages, out } = await rawWithPid(odd());
    expect(messages.every((m) => m.jsonrpc === "2.0")).toBe(true);
    expect(isRunning(pid)).toBe(true);
    child.stdin.end();
    expect(await exited).toBe(0);
    expect(await waitUntil(() => !isRunning(pid))).toBe(true);
    expect(out.stderr).toContain("agent disconnected");
  });

  it("kills a server that ignores its stdin closing", async () => {
    const { child, exited, pid } = await rawWithPid(odd("stubborn"));
    child.stdin.end();
    expect(await exited).toBe(0);
    expect(await waitUntil(() => !isRunning(pid))).toBe(true);
  });

  it("leaves no server behind when the firewall itself is killed", async () => {
    const { child, exited, pid } = await rawWithPid(odd());
    child.kill("SIGKILL");
    await exited;
    expect(await waitUntil(() => !isRunning(pid))).toBe(true);
  });
});

describe.concurrent("other behaviour", () => {
  it("does not hand its own environment to the server", async () => {
    const client = await connect(odd(), {}, { FAKE_SECRET_FOR_TEST: "not-a-real-secret" });
    try {
      expect(await callText(client, "env")).toBe("undefined");
    } finally {
      await client.close();
    }
  });

  it("forwards tool list changes, but not the untrusted new tool", async () => {
    const client = await connect(odd());
    try {
      let changed = false;
      client.setNotificationHandler("notifications/tools/list_changed", () => void (changed = true));
      await callText(client, "grow");
      expect(await waitUntil(() => changed)).toBe(true);
      expect((await client.listTools()).tools.map((t) => t.name)).not.toContain("extra");
    } finally {
      await client.close();
    }
  });

  it.each([
    [["--policy", ALLOW_ALL, "node"]],
    [["--policy", ALLOW_ALL, "--"]],
    [["--", "node"]],
    [["--policy", ALLOW_ALL, "--timeout-ms", "0", "--", "node"]],
    [["--policy", ALLOW_ALL, "--bogus", "--", "node"]],
  ])(
    "rejects bad arguments %j",
    async (args) => {
      const { exited, out } = raw([CLI, ...args]);
      expect(await exited).toBe(2);
      expect(out.stderr).toContain("Usage:");
    },
  );
});
