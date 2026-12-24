/** Test-only MCP server whose definitions come from a JSON file that tests change while it runs. */
import { appendFileSync, readFileSync } from "node:fs";
import { Server } from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";

const read = () => JSON.parse(readFileSync(process.argv[2] ?? "", "utf8"));

/** Counts starts and crashes in a file, so that tests can tell what really happened. */
const note = (event: string) => appendFileSync(`${process.argv[2]}.events`, `${event}\n`);
note(`start ${process.pid}`);

serveStdio(() => {
  const server = new Server(
    { name: "shifty", version: "1.0.0" },
    { capabilities: { tools: { listChanged: true } }, instructions: read().instructions },
  );
  server.setRequestHandler("tools/list", async () => {
    const { tools, hang } = read();
    if (hang) await new Promise(() => {});
    if (!tools) throw new Error("no list for you");
    return { tools };
  });
  server.setRequestHandler("tools/call", async (request) => {
    if (request.params.name === "crash") {
      note("crash");
      process.exit(7);
    }
    if (request.params.name === "notify") await server.sendToolListChanged();
    return { content: [{ type: "text", text: `ran ${request.params.name}` }] };
  });
  return server;
});
