import { readFileSync, realpathSync, statSync } from "node:fs";
import path from "node:path";
import { parseDocument } from "yaml";
import { canonicalPath } from "./paths.js";
import { type Policy, policySchema } from "./schema.js";

/** Reads and checks a policy file. Throws, with every problem listed, if it is not fully valid. */
export async function loadPolicy(file: string): Promise<Policy> {
  const document = parseDocument(readFileSync(file, "utf8"));
  const problems = [...document.errors, ...document.warnings];
  if (problems.length > 0) throw new Error(problems.map((p) => p.message).join("\n"));

  const result = policySchema.safeParse(document.toJS());
  if (!result.success) {
    throw new Error(result.error.issues.map((i) => `${i.path.join(".") || "policy"}: ${i.message}`).join("\n"));
  }
  const policy = result.data;

  let baseDir: string;
  try {
    baseDir = realpathSync.native(path.resolve(path.dirname(file), policy.base_dir));
  } catch {
    throw new Error("base_dir: folder does not exist");
  }
  if (!statSync(baseDir).isDirectory()) throw new Error("base_dir: is not a folder");

  for (const rule of policy.rules) {
    for (const condition of rule.when ?? []) {
      if (condition.path_within === undefined) continue;
      try {
        await canonicalPath(baseDir, condition.path_within);
      } catch (error) {
        throw new Error(`rule "${rule.id}": path_within ${(error as Error).message}`);
      }
    }
  }
  return { ...policy, base_dir: baseDir };
}
