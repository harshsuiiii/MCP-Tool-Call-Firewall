import path from "node:path";
import { PathError, canonicalPath, isInside } from "./paths.js";
import { type Condition, type Policy, type Rule, fullMatch } from "./schema.js";

export type Decision =
  | { action: "allow"; ruleId: string }
  | { action: "ask"; ruleId: string; reason: string }
  | { action: "deny"; ruleId: string | null; reason: string; cause: "rule" | "no_match" | "error" | "secret" | "tampered" };

type Outcome = "match" | "no_match" | { error: string };

/** Limits how much hostile input a slow policy regex can be fed. */
const MAX_REGEX_INPUT = 10_000;
const MAX_TOOL_NAME = 256;
const CASE_INSENSITIVE_FILES = process.platform === "win32" || process.platform === "darwin";

/** Decides one call. Never throws: any failure is a deny. */
export async function evaluate(policy: Policy, tool: string, args: Record<string, unknown>): Promise<Decision> {
  try {
    return await decide(policy, tool, args);
  } catch {
    return { action: "deny", ruleId: null, reason: "internal error while checking the policy", cause: "error" };
  }
}

async function decide(policy: Policy, tool: string, args: Record<string, unknown>): Promise<Decision> {
  if (tool.length > MAX_TOOL_NAME) {
    return { action: "deny", ruleId: null, reason: "tool name is too long", cause: "error" };
  }
  const matched: Rule[] = [];
  let failure: Decision | undefined;
  for (const rule of policy.rules) {
    if (!toolMatches(rule.tool, tool)) continue;
    const outcome = await checkRule(policy, rule, args);
    if (outcome === "match") matched.push(rule);
    else if (outcome !== "no_match") {
      failure ??= { action: "deny", ruleId: rule.id, reason: outcome.error, cause: "error" };
    }
  }

  const deny = matched.find((rule) => rule.action === "deny");
  if (deny) return { action: "deny", ruleId: deny.id, reason: deny.reason ?? "denied by policy", cause: "rule" };
  // A rule we could not check might have been a deny, so it outranks ask and allow.
  if (failure) return failure;
  const ask = matched.find((rule) => rule.action === "ask");
  if (ask) return { action: "ask", ruleId: ask.id, reason: ask.reason ?? "needs human approval" };
  const allow = matched.find((rule) => rule.action === "allow");
  if (allow) return { action: "allow", ruleId: allow.id };
  return { action: "deny", ruleId: null, reason: "no policy rule allows this call", cause: "no_match" };
}

/** True when no arguments could ever get this tool past the policy. */
export function isAlwaysDenied(policy: Policy, tool: string): boolean {
  if (tool.length > MAX_TOOL_NAME) return true;
  const rules = policy.rules.filter((rule) => toolMatches(rule.tool, tool));
  return rules.some((rule) => rule.action === "deny" && !rule.when) || rules.every((rule) => rule.action === "deny");
}

export function toolMatches(pattern: string, tool: string): boolean {
  const source = pattern
    .split(/\*+/)
    .map((literal) => literal.replace(/[\\^$.*+?()[\]{}|/]/g, "\\$&"))
    .join(".*");
  return fullMatch(source).test(tool);
}

async function checkRule(policy: Policy, rule: Rule, args: Record<string, unknown>): Promise<Outcome> {
  // Every condition is checked, so the result does not depend on their order.
  let result: Outcome = "match";
  for (const condition of rule.when ?? []) {
    const outcome = await checkCondition(policy.base_dir, condition, args);
    if (typeof outcome === "object") return { error: `argument "${condition.arg}" ${outcome.error}` };
    if (outcome === "no_match") result = "no_match";
  }
  return result;
}

async function checkCondition(baseDir: string, condition: Condition, args: Record<string, unknown>): Promise<Outcome> {
  if (!Object.hasOwn(args, condition.arg)) return "no_match";
  const value = args[condition.arg];

  if (condition.equals !== undefined) {
    // "true" is not true, but a lenient server may treat it so: refuse, don't guess.
    if (kind(value) !== kind(condition.equals)) return { error: `is not a ${kind(condition.equals)}` };
    return value === condition.equals ? "match" : "no_match";
  }

  if (typeof value !== "string") return { error: "is not a string" };
  if (value.length > MAX_REGEX_INPUT) return { error: "is too long to check" };
  if (condition.matches !== undefined) return fullMatch(condition.matches).test(value) ? "match" : "no_match";

  try {
    const target = await canonicalPath(baseDir, value);
    if (condition.path_within !== undefined) {
      return isInside(await canonicalPath(baseDir, condition.path_within), target) ? "match" : "no_match";
    }
    if (condition.path_matches !== undefined) {
      const shown = isInside(baseDir, target) ? path.relative(baseDir, target) : target;
      const slashed = shown.split(path.sep).join("/");
      return fullMatch(condition.path_matches, CASE_INSENSITIVE_FILES).test(slashed) ? "match" : "no_match";
    }
  } catch (error) {
    if (error instanceof PathError) return { error: error.message };
    throw error;
  }
  throw new Error("condition has no operator");
}

const kind = (value: unknown): string => (value === null ? "null" : Array.isArray(value) ? "array" : typeof value);
