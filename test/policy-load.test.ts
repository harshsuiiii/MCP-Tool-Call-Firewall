import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { loadPolicy } from "../src/policy/load.js";

const temp = await realpath(await mkdtemp(path.join(tmpdir(), "mcpfw-load-")));
await mkdir(path.join(temp, "box"));
await writeFile(path.join(temp, "plain.txt"), "x");
afterAll(() => rm(temp, { recursive: true, force: true }));

let count = 0;
async function load(yaml: string) {
  const file = path.join(temp, `policy-${count++}.yaml`);
  await writeFile(file, yaml);
  return loadPolicy(file);
}
const withRules = (rules: string, base = "box") => `version: 1\nbase_dir: ${base}\nrules:\n${rules}\n`;
const withWhen = (when: string) => withRules(`  - { id: a, tool: t, action: allow, when: ${when} }`);
const GOOD = "  - { id: a, tool: t, action: allow }";

describe("loadPolicy", () => {
  it("accepts a valid policy and resolves base_dir from the policy file", async () => {
    expect((await load(withRules(GOOD))).base_dir).toBe(path.join(temp, "box"));
  });

  it("accepts the example policy's rules", async () => {
    const { readFile } = await import("node:fs/promises");
    const example = await readFile(path.resolve(import.meta.dirname, "../policy.example.yaml"), "utf8");
    expect((await load(example.replace("./sandbox", "./box"))).rules).toHaveLength(5);
  });

  it.each<[string, string, RegExp]>([
    ["an empty file", "", /policy/],
    ["broken YAML", "rules: [", /./],
    ["a repeated key", `${withRules(GOOD)}version: 1\n`, /unique/i],
    ["two documents", `${withRules(GOOD)}---\nversion: 1\n`, /document/i],
    ["an unknown YAML tag", withRules("  - { id: a, tool: !x t, action: allow }"), /tag/i],
    ["a wrong version", withRules(GOOD).replace("version: 1", "version: 2"), /version/],
    ["a missing version", withRules(GOOD).replace("version: 1\n", ""), /version/],
    ["an unknown top-level key", `${withRules(GOOD)}default: allow\n`, /default/],
    ["no rules", "version: 1\nbase_dir: box\nrules: []\n", /rules/],
    ["a misspelled rule key", withRules("  - { id: a, tool: t, action: allow, wehn: [] }"), /wehn/],
    ["an unknown action", withRules("  - { id: a, tool: t, action: permit }"), /action/],
    ["a missing id", withRules("  - { tool: t, action: allow }"), /id/],
    ["duplicate ids", withRules(`${GOOD}\n${GOOD}`), /duplicate rule id "a"/],
    ["a misspelled label", withRules(GOOD).replace("rules:", "labels: { untrusted_source: [a], outbuond: [b] }\nrules:"), /outbuond/],
    ["only half of the labels", withRules(GOOD).replace("rules:", "labels: { outbound: [b] }\nrules:"), /untrusted_source/],
    ["an empty label", withRules(GOOD).replace("rules:", "labels: { untrusted_source: [], outbound: [b] }\nrules:"), /untrusted_source/],
    ["an empty `when`", withWhen("[]"), /when/],
    ["a blank `when`", withRules("  - id: a\n    tool: t\n    action: allow\n    when:"), /when/],
    ["no operator", withWhen("[{ arg: p }]"), /exactly one/],
    ["two operators", withWhen("[{ arg: p, equals: 1, matches: x }]"), /exactly one/],
    ["an unknown operator", withWhen("[{ arg: p, contains: x }]"), /contains/],
    ["an invalid regex", withWhen("[{ arg: p, matches: '(' }]"), /regular expression/],
    ["a regex that escapes its anchors", withWhen("[{ arg: p, matches: 'a)|(b' }]"), /regular expression/],
    ["an unusable path_within", withWhen("[{ arg: p, path_within: '~/x' }]"), /path_within/],
    ["a missing base_dir folder", withRules(GOOD, "nowhere"), /does not exist/],
    ["a base_dir that is a file", withRules(GOOD, "plain.txt"), /not a folder/],
  ])("refuses %s", async (_name, yaml, message) => {
    await expect(load(yaml)).rejects.toThrow(message);
  });

  it("refuses a missing file", async () => {
    await expect(loadPolicy(path.join(temp, "none.yaml"))).rejects.toThrow();
  });
});
