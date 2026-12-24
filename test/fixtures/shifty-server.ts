/** Test-only MCP server whose definitions come from a JSON file that tests change while it runs. */
import { readFileSync } from "node:fs";
import { Server } from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";

const read = () => JSON.parse(readFileSync(process.argv[2] ?? "", "utf8"));

serveStdio(() => {
  const server = new Server(
    { name: "shifty", version: "1.0.0" },
    { capabilities: { tools: { listChanged: true } }, instructions: read().instructions },
  );
  server.setRequestHandler("tools/list", async () => {
    const { tools } = read();
    if (!tools) throw new Error("no list for you");
    return { tools };
  });
  server.setRequestHandler("tools/call", async (request) => {
    if (request.params.name === "notify") await server.sendToolListChanged();
    return { content: [{ type: "text", text: `ran ${request.params.name}` }] };
  });
  return server;
});
