import { mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { evaluate, isAlwaysDenied } from "../src/policy/evaluate.js";
import { canonicalPath } from "../src/policy/paths.js";
import type { Condition, Policy, Rule } from "../src/policy/schema.js";

const WINDOWS = process.platform === "win32";
const temp = await realpath(await mkdtemp(path.join(tmpdir(), "mcpfw-eval-")));
const box = path.join(temp, "box");
const outside = path.join(temp, "box-outside"); // shares a name prefix with box on purpose
await mkdir(path.join(box, "sub"), { recursive: true });
await mkdir(path.join(box, "secrets"));
await mkdir(outside);
await writeFile(path.join(outside, "secret.txt"), "FAKE");
await writeFile(path.join(box, "a.txt"), "x");
await symlink(outside, path.join(box, "link"), "junction");
await symlink(path.join(box, "secrets"), path.join(box, "alias"), "junction");
await symlink(path.join(temp, "gone"), path.join(box, "dangling"), "junction");
const canLinkFiles = await symlink(path.join(outside, "secret.txt"), path.join(box, "flink"), "file").then(
  () => true,
  () => false,
);
afterAll(() => rm(temp, { recursive: true, force: true }));

const policy = (...rules: Rule[]): Policy => ({ version: 1, base_dir: box, rules });
const rule = (action: Rule["action"], tool = "*", when?: Condition[]): Rule => ({
  id: `${action}-rule`,
  tool,
  action,
  ...(when ? { when } : {}),
});
const inBox = policy(rule("allow", "read", [{ arg: "path", path_within: "." }]));
const read = (value: unknown) => evaluate(inBox, "read", { path: value });

describe("precedence", () => {
  const [allow, ask, deny] = [rule("allow"), rule("ask"), rule("deny")];
  const orders = (rules: Rule[]) => [policy(...rules), policy(...rules.toReversed())];

  it("denies when nothing matches", async () => {
    expect(await evaluate(policy(rule("allow", "other")), "t", {})).toMatchObject({ action: "deny", cause: "no_match" });
  });
  it("deny beats ask and allow, in any order", async () => {
    for (const p of orders([allow, ask, deny])) {
      expect(await evaluate(p, "t", {})).toMatchObject({ action: "deny", ruleId: "deny-rule" });
    }
  });
  it("ask beats allow, in any order", async () => {
    for (const p of orders([allow, ask])) expect(await evaluate(p, "t", {})).toMatchObject({ action: "ask" });
  });
  it("allows when only allow matches", async () => {
    expect(await evaluate(policy(allow), "t", {})).toEqual({ action: "allow", ruleId: "allow-rule" });
  });
  it("a deny rule that cannot be checked beats a matching allow", async () => {
    const p = policy(allow, rule("deny", "*", [{ arg: "x", matches: "bad" }]));
    expect(await evaluate(p, "t", { x: "good" })).toMatchObject({ action: "allow" });
    expect(await evaluate(p, "t", { x: ["bad"] })).toMatchObject({ action: "deny", cause: "error" });
  });
});

describe("tool names", () => {
  it.each<[string, string, boolean]>([
    ["read_*", "read_file", true],
    ["read_*", "read_", true],
    ["read_*", "xread_file", false],
    ["*_file", "read_file", true],
    ["*_file", "read_files", false],
    ["read_file", "READ_FILE", false],
    ["a.b", "axb", false],
    ["*", "with\nnewline", true],
    ["read", "read\n", false],
  ])("%j against %j is %j", async (pattern, tool, matches) => {
    expect((await evaluate(policy(rule("allow", pattern)), tool, {})).action === "allow").toBe(matches);
  });
  it("refuses an absurdly long name", async () => {
    expect(await evaluate(policy(rule("allow")), "a".repeat(5000), {})).toMatchObject({ cause: "error" });
  });
});

describe("conditions", () => {
  const check = async (condition: Condition, args: Record<string, unknown>) => {
    const decision = await evaluate(policy(rule("allow", "*", [condition])), "t", args);
    return decision.action === "allow" ? "match" : decision.action === "deny" ? decision.cause : "ask";
  };

  it("equals compares strictly and refuses a different type", async () => {
    expect(await check({ arg: "f", equals: true }, { f: true })).toBe("match");
    expect(await check({ arg: "f", equals: true }, { f: false })).toBe("no_match");
    expect(await check({ arg: "f", equals: true }, { f: "true" })).toBe("error");
    expect(await check({ arg: "f", equals: null }, { f: null })).toBe("match");
  });
  it("matches must cover the whole value", async () => {
    expect(await check({ arg: "s", matches: "ab+" }, { s: "abb" })).toBe("match");
    expect(await check({ arg: "s", matches: "ab+" }, { s: "abb; rm" })).toBe("no_match");
    expect(await check({ arg: "s", matches: "a|b" }, { s: "bad" })).toBe("no_match");
    expect(await check({ arg: "s", matches: "ab" }, { s: "ab\n" })).toBe("no_match");
    expect(await check({ arg: "s", matches: ".*DROP.*" }, { s: "x\nDROP\ny" })).toBe("match");
    expect(await check({ arg: "s", matches: ".*" }, { s: "x".repeat(10_001) })).toBe("error");
  });
  it("a missing or inherited argument does not match", async () => {
    expect(await check({ arg: "s", matches: ".*" }, {})).toBe("no_match");
    expect(await check({ arg: "toString", matches: ".*" }, {})).toBe("no_match");
  });
  it("needs every condition to hold", async () => {
    const p = policy(rule("allow", "*", [{ arg: "a", equals: 1 }, { arg: "b", equals: 2 }]));
    expect(await evaluate(p, "t", { a: 1, b: 2 })).toMatchObject({ action: "allow" });
    expect(await evaluate(p, "t", { a: 1, b: 3 })).toMatchObject({ action: "deny" });
  });
});

describe("path_within", () => {
  it.each([".", "a.txt", "sub/../a.txt", "sub/new/deep.txt", "..name", box, path.join(box, "a.txt")])(
    "allows %j",
    async (value) => {
      expect(await read(value)).toMatchObject({ action: "allow" });
    },
  );
  it.each(["..", "../box-outside/secret.txt", "sub/../../x", outside, "link", "link/secret.txt", "link/new.txt", "link/n/m"])(
    "blocks escape %j",
    async (value) => {
      expect(await read(value)).toMatchObject({ action: "deny", cause: "no_match" });
    },
  );
  it.each([["a\0b"], [""], ["~/x"], ["file:///etc/passwd"], ["dangling"], ["dangling/new"], ["link/../a.txt"], [42], [null], [["a.txt"]]])(
    "refuses to guess about %j",
    async (value) => {
      expect(await read(value)).toMatchObject({ action: "deny", cause: "error" });
    },
  );
  it.runIf(WINDOWS).each(["a.txt:hidden", "\\\\server\\share\\x", "\\\\?\\C:\\x", "\\\\.\\NUL", "C:x", "a.txt.", "a.txt ", "sub.\\a.txt"])(
    "refuses Windows form %j",
    async (value) => {
      expect(await read(value)).toMatchObject({ action: "deny", cause: "error" });
    },
  );
  it.runIf(WINDOWS)("ignores case and slash direction on Windows", async () => {
    expect(await read(path.join(box, "SUB").toUpperCase())).toMatchObject({ action: "allow" });
    expect(await read("sub\\..\\..\\x")).toMatchObject({ action: "deny" });
  });
  it.runIf(canLinkFiles)("blocks a file symlink to the outside", async () => {
    expect(await read("flink")).toMatchObject({ action: "deny" });
  });
  it("does not reveal real locations in the reason", async () => {
    for (const value of ["dangling", "link/secret.txt", "link/../a.txt"]) {
      expect(JSON.stringify(await read(value))).not.toContain("mcpfw-eval");
    }
  });
});

describe("deny rules on paths", () => {
  const p = policy(
    rule("allow"),
    { id: "env", tool: "*", action: "deny", when: [{ arg: "path", path_matches: "(.*/)?\\.env[^/]*" }] },
    { id: "secrets", tool: "*", action: "deny", when: [{ arg: "path", path_within: "secrets" }] },
  );
  const action = async (value: string) => (await evaluate(p, "read", { path: value })).action;

  it.each([".env", "sub/.env", "sub/../.env", "./.env.local", path.join(box, ".env"), "secrets/k", "alias/k", "alias"])(
    "blocks %j",
    async (value) => expect(await action(value)).toBe("deny"),
  );
  it.each(["env.txt", "a.env", "secrets-not/k"])("leaves %j alone", async (value) =>
    expect(await action(value)).toBe("allow"),
  );
  it.runIf(WINDOWS).each([".ENV", "sub\\.Env", "SECRETS/k", ".env."])("blocks Windows spelling %j", async (value) =>
    expect(await action(value)).toBe("deny"),
  );
});

describe("isAlwaysDenied", () => {
  const cond: Condition[] = [{ arg: "a", equals: 1 }];
  it.each<[string, Rule[], boolean]>([
    ["no rule", [], true],
    ["only a conditional deny", [rule("deny", "*", cond)], true],
    ["allow and unconditional deny", [rule("allow"), rule("deny")], true],
    ["allow and conditional deny", [rule("allow"), rule("deny", "*", cond)], false],
    ["conditional allow", [rule("allow", "*", cond)], false],
    ["ask", [rule("ask")], false],
  ])("%s", (_name, rules, hidden) => expect(isAlwaysDenied(policy(...rules), "t")).toBe(hidden));
});

it("canonicalPath is fast enough to run on every call", async () => {
  let best = Infinity; // the average would measure how busy the machine is
  for (let i = 0; i < 50; i++) {
    const start = performance.now();
    await canonicalPath(box, "sub/new.txt");
    best = Math.min(best, performance.now() - start);
  }
  expect(best).toBeLessThan(200); // catches a gross slowdown, not a slow machine
});
