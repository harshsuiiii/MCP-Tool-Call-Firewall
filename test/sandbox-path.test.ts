import { mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { resolveInSandbox } from "../demo/sandbox-path.js";

const temp = await realpath(await mkdtemp(path.join(tmpdir(), "mcpfw-path-")));
const root = path.join(temp, "box");
const outside = path.join(temp, "box-outside"); // shares a name prefix with root on purpose

/** Windows needs Developer Mode or admin rights to create file symlinks. */
await mkdir(outside, { recursive: true });
await writeFile(path.join(outside, "secret.txt"), "FAKE");
const canLinkFiles = await symlink(path.join(outside, "secret.txt"), path.join(temp, "probe"), "file").then(
  () => true,
  () => false,
);

beforeAll(async () => {
  await mkdir(path.join(root, "sub"), { recursive: true });
  await writeFile(path.join(root, "a.txt"), "x");
  await symlink(outside, path.join(root, "link"), "junction");
  await symlink(path.join(root, "sub"), path.join(root, "inner"), "junction");
  await symlink(path.join(temp, "gone"), path.join(root, "dangling"), "junction");
});
afterAll(() => rm(temp, { recursive: true, force: true }));

describe("resolveInSandbox", () => {
  it.each([
    [".", "."],
    ["a.txt", "a.txt"],
    ["sub/../a.txt", "a.txt"],
    ["new/deep/file.txt", "new/deep/file.txt"],
    ["..name", "..name"],
    ["inner/new.txt", "sub/new.txt"],
  ])("accepts %s", async (input, expected) => {
    expect(await resolveInSandbox(root, input)).toBe(path.join(root, expected));
  });

  it("accepts an absolute path inside the sandbox", async () => {
    expect(await resolveInSandbox(root, path.join(root, "a.txt"))).toBe(path.join(root, "a.txt"));
  });

  it.each(["..", "../box-outside/secret.txt", "sub/../../x", outside, "link", "link/secret.txt", "link/new.txt", "a\0b"])(
    "rejects %j",
    async (input) => {
      await expect(resolveInSandbox(root, input)).rejects.toThrow();
    },
  );

  it("rejects writing through a dangling link", async () => {
    await expect(resolveInSandbox(root, "dangling/new.txt")).rejects.toThrow();
    await expect(resolveInSandbox(root, "dangling")).rejects.toThrow();
  });

  it.runIf(process.platform === "win32").each(["a.txt:hidden", "\\\\server\\share\\x", "\\\\?\\C:\\Windows\\win.ini"])(
    "rejects Windows path %j",
    async (input) => {
      await expect(resolveInSandbox(root, input)).rejects.toThrow();
    },
  );

  it.runIf(canLinkFiles)("rejects a file symlink to the outside", async () => {
    await symlink(path.join(outside, "secret.txt"), path.join(root, "flink"), "file");
    await expect(resolveInSandbox(root, "flink")).rejects.toThrow("outside");
  });
});
