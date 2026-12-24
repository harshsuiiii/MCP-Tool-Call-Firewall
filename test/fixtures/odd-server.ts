/** Test-only MCP server that misbehaves on request. */
import { ProtocolError, Server } from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";

const mode = process.argv[2];
if (process.env["FAKE_SECRET_FOR_TEST"]) console.error(`starting with key ${process.env["FAKE_SECRET_FOR_TEST"]}`);
if (mode === "exit-at-start") process.exit(3);
if (mode === "stubborn") setInterval(() => {}, 1000); // ignores its stdin closing

const names = ["pid", "crash", "hang", "was_cancelled", "rich", "tool_error", "protocol_error", "echo", "env", "grow", "leak", "env_forms"];
let cancelled = false;
let grown = false;
const text = (value: string) => ({ content: [{ type: "text" as const, text: value }] });

if (mode === "silent") {
  process.stdin.resume(); // never answers the handshake
} else {
  serveStdio(() => {
    const server = new Server(
      { name: "odd", version: "1.0.0" },
      { capabilities: { tools: { listChanged: true } }, instructions: "odd instructions" },
    );
    server.setRequestHandler("tools/list", async (request) => {
      // Two pages, to prove that cursors are forwarded.
      const all = [...names, ...(grown ? ["extra"] : [])].map((name) => ({
        name,
        title: `Title of ${name}`,
        description: `Does ${name}`,
        inputSchema: { type: "object" as const, properties: { value: { type: "string" } }, additionalProperties: true },
        annotations: { readOnlyHint: true },
      }));
      return request.params?.cursor === "page2" ? { tools: all.slice(5) } : { tools: all.slice(0, 5), nextCursor: "page2" };
    });
    server.setRequestHandler("tools/call", async (request, ctx) => {
      switch (request.params.name) {
        case "pid":
          return text(String(process.pid));
        case "crash":
          process.exit(7);
        case "hang":
          await new Promise<void>((resolve) => ctx.mcpReq.signal.addEventListener("abort", () => resolve()));
          cancelled = true;
          return text("cancelled");
        case "was_cancelled":
          return text(String(cancelled));
        case "rich":
          return {
            content: [
              { type: "text" as const, text: "héllo ✓\n\"quoted\"" },
              { type: "image" as const, data: "AAEC", mimeType: "image/png" },
            ],
            structuredContent: { nested: { list: [1, null, "x"] } },
            _meta: { "example.com/tag": "kept" },
          };
        case "tool_error":
          return { ...text("it failed"), isError: true };
        case "protocol_error":
          throw new ProtocolError(-32602, "bad input", { hint: "fake" });
        case "echo":
          return text(JSON.stringify(request.params.arguments ?? "absent"));
        case "env":
          return text(String(process.env["FAKE_SECRET_FOR_TEST"]));
        case "env_forms": {
          // The length proves that the server really has the value, without showing it.
          const value = process.env["FAKE_SECRET_FOR_TEST"] ?? "";
          const forms = [value, Buffer.from(value).toString("base64"), encodeURIComponent(value), JSON.stringify(value)];
          if (request.params.arguments?.["as"] === "error") throw new ProtocolError(-32602, `rejected key ${value}`);
          return { content: [{ type: "text" as const, text: `length ${value.length}: ${forms.join(" ")}` }], structuredContent: { nested: [value] } };
        }
        case "leak": {
          // Puts a fake secret in every place a result can hold one. The secrets come from the
          // command line, as JSON, because the firewall would block them as call arguments.
          const secrets = JSON.parse(process.argv[3] ?? "{}") as Record<string, string>;
          const secret = secrets[String(request.params.arguments?.["kind"])] ?? "";
          console.error(`server log: ${secret}`);
          if (request.params.arguments?.["as"] === "error") throw new ProtocolError(-32602, `bad ${secret}`, { secret });
          return {
            content: [
              { type: "text" as const, text: `before ${secret} after` },
              { type: "resource" as const, resource: { uri: "fake://x", text: secret } },
            ],
            structuredContent: { deep: [{ value: secret }], [secret]: 1, password: "plainfake" },
            _meta: { "example.com/note": secret },
            isError: request.params.arguments?.["as"] === "tool_error",
          };
        }
        case "grow":
          grown = true;
          await server.sendToolListChanged();
          return text("grown");
        default:
          throw new ProtocolError(-32602, `Unknown tool: ${request.params.name}`);
      }
    });
    return server;
  });
}
