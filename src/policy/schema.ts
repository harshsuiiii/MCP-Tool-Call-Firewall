import * as z from "zod";

/**
 * Compiles a policy regex so that it must match the WHOLE value. A forgotten
 * anchor therefore cannot widen an allow rule, and "s" stops a newline in the
 * value from slipping past a deny rule.
 */
export function fullMatch(source: string, ignoreCase = false): RegExp {
  new RegExp(source, "su"); // must be valid alone: "a)|(b" would break out of the group below
  return new RegExp(`^(?:${source})$`, ignoreCase ? "sui" : "su");
}

const regexSource = z.string().min(1).superRefine((source, ctx) => {
  try {
    fullMatch(source);
  } catch {
    ctx.addIssue({ code: "custom", message: "is not a valid regular expression" });
  }
});

const OPERATORS = ["equals", "matches", "path_within", "path_matches"] as const;

const conditionSchema = z
  .strictObject({
    arg: z.string().min(1),
    equals: z.union([z.string(), z.number(), z.boolean(), z.null()]).optional(),
    matches: regexSource.optional(),
    path_within: z.string().min(1).optional(),
    path_matches: regexSource.optional(),
  })
  .refine((condition) => OPERATORS.filter((op) => condition[op] !== undefined).length === 1, {
    message: `needs exactly one of: ${OPERATORS.join(", ")}`,
  });

const ruleSchema = z.strictObject({
  id: z.string().regex(/^[A-Za-z0-9._-]{1,64}$/, "may contain only letters, digits, '.', '_' and '-'"),
  /** A tool name; "*" matches any run of characters. Case-sensitive. */
  tool: z.string().min(1).max(256),
  action: z.enum(["allow", "deny", "ask"]),
  /** Shown to the agent when the rule refuses a call. */
  reason: z.string().min(1).max(200).optional(),
  /** All conditions must hold. An empty list is refused: it would silently mean "always". */
  when: z.array(conditionSchema).min(1).optional(),
});

const toolPatterns = z.array(z.string().min(1).max(256)).min(1);

export const policySchema = z
  .strictObject({
    version: z.literal(1),
    /** Where relative path arguments start. Relative to the policy file itself. */
    base_dir: z.string().min(1),
    /** After an untrusted_source tool has been called, outbound tools need approval. */
    labels: z.strictObject({ untrusted_source: toolPatterns, outbound: toolPatterns }).optional(),
    rules: z.array(ruleSchema).min(1),
  })
  .superRefine((policy, ctx) => {
    const seen = new Set<string>();
    policy.rules.forEach((rule, index) => {
      if (seen.has(rule.id)) {
        ctx.addIssue({ code: "custom", path: ["rules", index, "id"], message: `duplicate rule id "${rule.id}"` });
      }
      seen.add(rule.id);
    });
  });

export type Condition = z.infer<typeof conditionSchema>;
export type Rule = z.infer<typeof ruleSchema>;
export type Policy = z.infer<typeof policySchema>;
