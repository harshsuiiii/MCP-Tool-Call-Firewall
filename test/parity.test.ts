/** Phase 1 "done when": the same results with and without the proxy. */
import { mkdtemp, mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import type { ClientOptions } from "@modelcontextprotocol/client";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { FILE_SERVER, ODD_SERVER, command, connect, outcome } from "./helpers.js";

const eras: [string, ClientOptions][] = [
  ["2025-era client", {}],
  ["2026-07-28 client", { versionNegotiation: { mode: { pin: "2026-07-28" } } }],
];

/** 2026-era results name the server that sent them. The proxy is a different server, so only that differs. */
const normalise = (value: unknown) =>
  JSON.parse(JSON.stringify(value), (key, v) => (key === "io.modelcontextprotocol/serverInfo" ? undefined : v));

let temp: string;
beforeAll(async () => {
  temp = await mkdtemp(path.join(tmpdir(), "mcpfw-parity-"));
});
afterAll(() => rm(temp, { recursive: true, force: true }));

describe.concurrent.each(eras)("%s", (era, options) => {
  it("file server behaves identically", async () => {
    const run = async (proxied: boolean) => {
      const box = path.join(temp, `${era}-${proxied}`, "box");
      await mkdir(path.join(box, "sub"), { recursive: true });
      await writeFile(path.join(box, "hello.txt"), "héllo\r\nworld");
      const client = await connect(command([FILE_SERVER, box], proxied), options);
      try {
        return {
          tools: (await client.listTools()).tools,
          calls: [
            await outcome(client, "list_files", {}),
            await outcome(client, "read_file", { path: "hello.txt" }),
            await outcome(client, "write_file", { path: "sub/new.txt", content: "data ✓" }),
            await outcome(client, "read_file", { path: "sub/new.txt" }),
            await outcome(client, "delete_file", { path: "hello.txt" }),
            await outcome(client, "read_file", { path: "../../secret.txt" }),
            await outcome(client, "read_file", { path: 42 }),
            await outcome(client, "read_file", {}),
          ],
          disk: (await readdir(box, { recursive: true })).sort(),
          written: await readFile(path.join(box, "sub/new.txt"), "utf8"),
        };
      } finally {
        await client.close();
      }
    };
    const [direct, proxied] = await Promise.all([run(false), run(true)]);
    expect(normalise(proxied)).toEqual(normalise(direct));
    // Guard against both sides failing in the same way.
    expect(direct.tools.map((t) => t.name).sort()).toEqual(["delete_file", "list_files", "read_file", "write_file"]);
    expect(direct.calls[1]).toMatchObject({ result: { content: [{ text: "héllo\r\nworld" }] } });
    expect(direct.calls[5]).toMatchObject({ result: { isError: true } });
    expect(direct.disk).toEqual(["sub", path.join("sub", "new.txt")]);
  });

  it("unusual results and errors come through identically", async () => {
    const run = async (proxied: boolean) => {
      const client = await connect(command([ODD_SERVER], proxied), options);
      try {
        const first = await client.request({ method: "tools/list", params: {} });
        const second = await client.request({ method: "tools/list", params: { cursor: first.nextCursor! } });
        return {
          instructions: client.getInstructions(),
          pages: [first.tools, first.nextCursor, second.tools, second.nextCursor],
          rich: await outcome(client, "rich"),
          toolError: await outcome(client, "tool_error"),
          protocolError: await outcome(client, "protocol_error"),
          echo: await outcome(client, "echo", { a: [1, { b: null }], "ключ": "✓", __proto__x: 1 }),
          noArgs: await outcome(client, "echo"),
        };
      } finally {
        await client.close();
      }
    };
    const [direct, proxied] = await Promise.all([run(false), run(true)]);
    expect(normalise(proxied)).toEqual(normalise(direct));
    expect(direct.protocolError.error).toMatchObject({ code: -32602, data: { hint: "fake" } });
    expect(direct.pages[1]).toBe("page2");
  });
});
