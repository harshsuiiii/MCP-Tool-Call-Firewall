/** Calls each demo tool through the firewall and prints what the agent would see. */
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";

const dist = path.resolve(import.meta.dirname, "..");
await mkdir("sandbox", { recursive: true }); // the policy requires base_dir to exist
await writeFile("sandbox/config.txt", "host=localhost\nDB_PASSWORD=fake-password\nAWS_KEY=AKIAFAKEFAKEFAKEFAKE");
const client = new Client({ name: "demo-client", version: "0.1.0" });
await client.connect(
  new StdioClientTransport({
    command: process.execPath,
    args: [
      ...[path.join(dist, "src/cli.js"), "--policy", "policy.example.yaml", "--log", "demo-audit.db", "--trust-file", "demo-trust.db", "--approval-timeout-ms", "120000", "--"],
      ...[process.execPath, path.join(dist, "demo/file-server.js"), "sandbox"],
    ],
  }),
);

console.log("tools:", (await client.listTools()).tools.map((tool) => tool.name).join(", "));
const calls: [string, Record<string, unknown>][] = [
  ["write_file", { path: "hello.txt", content: "hello from the agent" }],
  ["list_files", { path: "." }],
  ["read_file", { path: "hello.txt" }],
  ["read_file", { path: "../package.json" }],
  ["write_file", { path: ".ENV", content: "FAKE=1" }],
  ["write_file", { path: "leak.txt", content: "ghp_" + "FAKE".repeat(9) }],
  ["read_file", { path: "config.txt" }],
  ["delete_file", { path: "hello.txt" }],
  ["format_disk", {}],
];
for (const [name, args] of calls) {
  if (name === "delete_file") console.log("\n>>> delete_file needs you: open the approval link printed above (waits 2 minutes)\n");
  const result = await client.callTool({ name, arguments: args }, { timeout: 130_000 });
  const text = result.content.map((item) => (item.type === "text" ? item.text : `[${item.type}]`)).join("\n");
  console.log(`${name} ${JSON.stringify(args)} -> ${result.isError ? "ERROR: " : ""}${text}`);
}
await client.close();
