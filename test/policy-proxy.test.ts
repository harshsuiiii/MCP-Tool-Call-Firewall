/** The policy as the agent experiences it, end to end. */
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readFile, readdir, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import type { Client } from "@modelcontextprotocol/client";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { CLI, FILE_SERVER, command, connect } from "./helpers.js";

let temp: string;
let box: string;
let client: Client;

beforeAll(async () => {
  temp = await mkdtemp(path.join(tmpdir(), "mcpfw-e2e-"));
  box = path.join(temp, "sandbox");
  await mkdir(box);
  await mkdir(path.join(temp, "outside"));
  await symlink(path.join(temp, "outside"), path.join(box, "link"), "junction");
  await writeFile(path.join(box, "keep.txt"), "keep");
  const example = await readFile(path.resolve(import.meta.dirname, "../policy.example.yaml"), "utf8");
  // list_files gets an unconditional deny here, on top of its allow rule.
  await writeFile(path.join(temp, "policy.yaml"), `${example}\n  - { id: no-list, tool: list_files, action: deny }\n`);
  client = await connect(command([FILE_SERVER, box], true, ["--approval-timeout-ms", "300"], path.join(temp, "policy.yaml")));
});
afterAll(async () => {
  await client?.close();
  await rm(temp, { recursive: true, force: true });
});

async function call(name: string, args: Record<string, unknown>) {
  const result = await client.callTool({ name, arguments: args });
  const first = result.content[0];
  return { blocked: result.isError === true, text: first?.type === "text" ? first.text : "" };
}

describe("firewall with the example policy", () => {
  it("hides always-denied tools but shows conditional and ask tools", async () => {
    expect((await client.listTools()).tools.map((t) => t.name).sort()).toEqual(["delete_file", "read_file", "write_file"]);
  });
  it("lets allowed calls through", async () => {
    expect(await call("write_file", { path: "new.txt", content: "hi" })).toEqual({ blocked: false, text: "Wrote new.txt" });
    expect(await call("read_file", { path: "new.txt" })).toEqual({ blocked: false, text: "hi" });
  });
  it("refuses with the reason and the rule, and does not run the call", async () => {
    expect(await call("write_file", { path: ".env", content: "x" })).toEqual({
      blocked: true,
      text: "Blocked by firewall: Environment files are off limits (rule: no-env-files). The call was not executed.",
    });
    expect((await call("delete_file", { path: "keep.txt" })).text).toMatch(/needs human approval.*rule: confirm-delete/);
    expect((await call("write_file", { path: "link/x.txt", content: "x" })).text).toContain("no policy rule allows this call");
    expect((await call("write_file", { path: "../x.txt", content: "x" })).blocked).toBe(true);
    expect(await readdir(box)).not.toContain(".env");
    expect(await readFile(path.join(box, "keep.txt"), "utf8")).toBe("keep");
    expect(await readdir(path.join(temp, "outside"))).toEqual([]);
    expect(await readdir(temp)).not.toContain("x.txt");
  });
  it("still refuses a hidden or unknown tool that is called anyway", async () => {
    expect((await call("list_files", { path: "." })).text).toContain("rule: no-list");
    expect((await call("made_up", {})).text).toContain("no policy rule allows this call");
  });
});

it("does not start the server when the policy is invalid", async () => {
  const bad = path.join(temp, "bad.yaml");
  await writeFile(bad, "version: 1\nbase_dir: .\nrules: []\n");
  const never = path.join(temp, "never-created");
  const run = await new Promise<{ code: unknown; stderr: string; stdout: string }>((resolve) =>
    execFile(process.execPath, [CLI, "--policy", bad, "--", process.execPath, FILE_SERVER, never], (error, stdout, stderr) =>
      resolve({ code: error?.code, stdout, stderr }),
    ),
  );
  expect(run.code).toBe(1);
  expect(run.stderr).toContain("invalid policy");
  expect(run.stdout).toBe("");
  expect(await readdir(temp)).not.toContain("never-created");
});
