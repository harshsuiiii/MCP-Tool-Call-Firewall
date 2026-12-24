import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { Client, type ClientOptions } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";

const dist = path.resolve(import.meta.dirname, "../dist");
export const CLI = path.join(dist, "src/cli.js");
export const FILE_SERVER = path.join(dist, "demo/file-server.js");
export const ODD_SERVER = path.join(dist, "test/fixtures/odd-server.js");

/** Allows every call, for tests that are not about the policy. */
export const ALLOW_ALL = path.resolve(import.meta.dirname, "fixtures/allow-all.yaml");

/** Keeps test runs out of the real log in the user's home folder. */
const logs = mkdtempSync(path.join(tmpdir(), "mcpfw-log-"));
process.once("exit", () => rmSync(logs, { recursive: true, force: true, maxRetries: 5 }));
let logCount = 0;
export const newLog = () => path.join(logs, `${logCount++}.db`);

/** Obvious fakes, joined at run time so that secret scanners do not flag this file. */
export const FAKE = {
  "private-key": ["-----BEGIN FAKE PRIVATE KEY-----", "RkFLRUZBS0U=", "-----END FAKE PRIVATE KEY-----"].join("\n"),
  "aws-access-key": "AKIA" + "FAKE".repeat(4),
  "github-token": "ghp_" + "FAKE".repeat(9),
  "gitlab-token": "glpat-" + "FAKE".repeat(5),
  "slack-token": "xoxb-" + "0000-FAKE".repeat(2),
  "stripe-key": "sk_live_" + "FAKE".repeat(4),
  "api-key": "sk-ant-" + "FAKE0".repeat(5),
  "google-api-key": "AIza" + "FAKE0".repeat(7),
  "npm-token": "npm_" + "FAKE".repeat(9),
  jwt: ["eyJ" + "FAKE".repeat(3), "eyJ" + "FAKE".repeat(3), "FAKESIG"].join("."),
  "url-password": "postgres://user:" + "fakepassword@localhost/db",
};

/** Arguments for `node` that run `server` directly, or behind the firewall. */
export function command(server: string[], proxied: boolean, flags: string[] = [], policy = ALLOW_ALL, logFile = newLog(), trustFile = newLog()): string[] {
  return proxied ? [CLI, "--policy", policy, "--log", logFile, "--trust-file", trustFile, ...flags, "--", process.execPath, ...server] : server;
}

export async function connect(args: string[], options: ClientOptions = {}, env?: Record<string, string>) {
  const client = new Client({ name: "test-client", version: "1.0.0" }, options);
  await client.connect(
    new StdioClientTransport({ command: process.execPath, args, stderr: "ignore", ...(env ? { env } : {}) }),
  );
  return client;
}

/** The full outcome of a call, whether it succeeded or failed, for comparing. */
export async function outcome(client: Client, name: string, args?: Record<string, unknown>) {
  try {
    return { result: await client.request({ method: "tools/call", params: args ? { name, arguments: args } : { name } }) };
  } catch (error) {
    const e = error as { code?: unknown; message?: unknown; data?: unknown };
    return { error: { code: e.code, message: e.message, data: e.data } };
  }
}

export async function callText(client: Client, name: string): Promise<string> {
  const result = await client.callTool({ name });
  const first = result.content[0];
  if (first?.type !== "text") throw new Error("expected text");
  return first.text;
}

export function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

export async function waitUntil(check: () => boolean, ms = 20_000): Promise<boolean> {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) return false;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  return true;
}
