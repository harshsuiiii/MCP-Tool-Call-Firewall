/**
 * Demo MCP file server, limited to one disposable folder.
 * Usage: node file-server.js <sandbox-folder>
 */
import { mkdir, readFile, readdir, realpath, stat, unlink, writeFile } from "node:fs/promises";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import * as z from "zod";
import { resolveInSandbox } from "./sandbox-path.js";

const folder = process.argv[2];
if (!folder) {
  console.error("Usage: file-server <sandbox-folder>");
  process.exit(2);
}
await mkdir(folder, { recursive: true });
const root = await realpath(folder);

const text = (value: string) => ({ content: [{ type: "text" as const, text: value }] });

serveStdio(() => {
  const server = new McpServer({ name: "demo-file-server", version: "0.1.0" });
  const filePath = z.string().describe("Path relative to the sandbox folder");

  server.registerTool(
    "list_files",
    { description: "List the entries of a folder", inputSchema: z.object({ path: filePath.default(".") }) },
    async (args) => {
      const entries = await readdir(await resolveInSandbox(root, args.path), { withFileTypes: true });
      return text(entries.map((e) => (e.isDirectory() ? `${e.name}/` : e.name)).sort().join("\n"));
    },
  );

  server.registerTool(
    "read_file",
    { description: "Read a UTF-8 text file", inputSchema: z.object({ path: filePath }) },
    async (args) => text(await readFile(await resolveInSandbox(root, args.path), "utf8")),
  );

  server.registerTool(
    "write_file",
    {
      description: "Create or overwrite a UTF-8 text file",
      inputSchema: z.object({ path: filePath, content: z.string() }),
    },
    async (args) => {
      await writeFile(await resolveInSandbox(root, args.path), args.content, "utf8");
      return text(`Wrote ${args.path}`);
    },
  );

  server.registerTool(
    "delete_file",
    { description: "Delete one file", inputSchema: z.object({ path: filePath }) },
    async (args) => {
      const target = await resolveInSandbox(root, args.path);
      if (!(await stat(target)).isFile()) throw new Error("Not a file");
      await unlink(target);
      return text(`Deleted ${args.path}`);
    },
  );

  return server;
});

console.error(`demo file server: serving ${path.basename(root)}`);
