import { parseArgs } from "node:util";
import { printable } from "../log.js";
import { AuditLog, DEFAULT_LOG } from "./store.js";

export const VIEW_USAGE =
  "Usage: mcp-firewall log [--log <file>] [--tool <name or pattern*>] [--decision allow|deny|ask] [--session <id>] [--limit <n>] [--json]";

/** The `mcp-firewall log` command. Not an MCP session, so it may write to stdout. */
export function viewLog(argv: string[]): void {
  const { values } = parseArgs({
    args: argv,
    options: {
      log: { type: "string", default: DEFAULT_LOG },
      tool: { type: "string" },
      decision: { type: "string" },
      session: { type: "string" },
      limit: { type: "string", default: "20" },
      json: { type: "boolean", default: false },
    },
    strict: true,
  });
  const limit = Number(values.limit);
  if (!Number.isInteger(limit) || limit < 1) throw new Error("--limit must be a positive whole number");
  if (values.decision !== undefined && !["allow", "deny", "ask"].includes(values.decision)) {
    throw new Error("--decision must be allow, deny or ask");
  }

  const audit = AuditLog.openReadOnly(values.log);
  try {
    const { tool, decision, session } = values;
    const rows = audit.recent({
      limit,
      ...(tool === undefined ? {} : { tool }),
      ...(decision === undefined ? {} : { decision }),
      ...(session === undefined ? {} : { session }),
    });
    // Tool names and arguments come from the agent: never print them raw.
    const print = (line: string) => process.stdout.write(`${printable(line)}\n`);
    if (rows.length === 0) print("No matching decisions.");
    for (const row of rows.reverse()) {
      if (values.json) {
        print(JSON.stringify(row));
        continue;
      }
      const latency = row.latency_ms === null ? "unfinished" : `${row.latency_ms.toFixed(1)} ms`;
      print(`${row.time}  ${row.decision.toUpperCase().padEnd(5)}  ${row.tool}  ${row.args}`);
      const approval = row.approval ? `  approval: ${row.approval}` : "";
      print(`    rule: ${row.rule ?? "none"}${approval}  ${latency}  session: ${row.session}`);
      if (row.reason !== null) print(`    reason: ${row.reason}`);
      if (row.error !== null) print(`    error: ${row.error}`);
    }
  } finally {
    audit.close();
  }
}
