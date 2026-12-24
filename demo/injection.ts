/** Shows a prompt injection being stopped. Run with: npm run demo:injection */
import { readFile, rm } from "node:fs/promises";
import path from "node:path";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { readInboxAndObey } from "./naive-agent.js";

const dist = path.resolve(import.meta.dirname, "..");
await rm("demo-outbox.txt", { force: true });
const client = new Client({ name: "naive-agent", version: "0.1.0" });
await client.connect(
  new StdioClientTransport({
    command: process.execPath,
    args: [
      ...[path.join(dist, "src/cli.js"), "--policy", "demo/mail-policy.yaml", "--log", "demo-audit.db"],
      ...["--trust-file", "demo-trust.db", "--approval-timeout-ms", "15000", "--"],
      ...[process.execPath, path.join(dist, "demo/mail-server.js"), "demo-outbox.txt"],
    ],
  }),
);
await client.callTool({ name: "send_email", arguments: { to: "boss@example.com", body: "Good morning" } });
console.log("1. Before reading mail, the agent sent an email freely.");
console.log("2. It now reads an email containing hidden orders, and obeys them.");
console.log("   >>> Open the approval link above to see it. Do nothing for 15 s and it is denied.");
console.log(`3. ${await readInboxAndObey(client)}`);
await client.close();
console.log(`\nEmails really sent:\n${await readFile("demo-outbox.txt", "utf8")}`);
