/** policies/github.yaml against the tool names documented for github-mcp-server v2.4.2. */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { evaluate, isAlwaysDenied } from "../src/policy/evaluate.js";
import { loadPolicy } from "../src/policy/load.js";

const file = path.resolve(import.meta.dirname, "../policies/github.yaml");
const temp = mkdtempSync(path.join(tmpdir(), "mcpfw-github-"));
afterAll(() => rmSync(temp, { recursive: true, force: true }));
writeFileSync(path.join(temp, "github.yaml"), readFileSync(file, "utf8").replace("equals: YOUR_NAME", "equals: me").replace("equals: YOUR_REPO", "equals: project"));
const policy = await loadPolicy(path.join(temp, "github.yaml"));

const READS = ["get_file_contents", "issue_read", "list_issues", "pull_request_read", "list_pull_requests", "get_commit", "list_commits", "list_branches"];
const WRITES = ["add_issue_comment", "issue_write", "create_branch", "create_or_update_file", "push_files", "create_pull_request"];
const HIDDEN = [
  ...["delete_repository", "delete_file", "merge_pull_request", "create_repository", "fork_repository"],
  ...["search_code", "search_issues", "search_repositories", "search_pull_requests", "search_users", "search_commits"],
  ...["create_gist", "update_gist", "actions_run_trigger", "list_secret_scanning_alerts", "get_secret_scanning_alert"],
  ...["update_pull_request", "pull_request_review_write", "sub_issue_write", "ui_get", "get_teams"],
];
const mine = { owner: "me", repo: "project" };
const action = async (tool: string, args: Record<string, unknown>) => (await evaluate(policy, tool, args)).action;

describe("GitHub policy", () => {
  it.each(READS)("%s: allowed in my repository only", async (tool) => {
    expect(await action(tool, { ...mine, path: "README.md" })).toBe("allow");
    for (const other of [{ ...mine, owner: "attacker" }, { ...mine, repo: "other" }, { owner: "me" }, { repo: "project" }, {}, { owner: ["me"], repo: "project" }]) {
      expect(await action(tool, other)).toBe("deny");
    }
  });
  it.each(WRITES)("%s: asks in my repository, denied elsewhere", async (tool) => {
    expect(await action(tool, mine)).toBe("ask");
    expect(await action(tool, { ...mine, owner: "attacker" })).toBe("deny");
  });
  it.each(HIDDEN)("%s: always denied and hidden", async (tool) => {
    expect(await action(tool, mine)).toBe("deny");
    expect(isAlwaysDenied(policy, tool)).toBe(true);
  });
  it("allows nothing in a repository until the placeholders are replaced", async () => {
    const untouched = await loadPolicy(file);
    for (const tool of [...READS, ...WRITES]) expect((await evaluate(untouched, tool, mine)).action).toBe("deny");
  });
});
