import { homedir } from "node:os";
import path from "node:path";
import Database from "better-sqlite3";
import type { ApprovalOutcome } from "../approvals/queue.js";
import { redactText, redactValue } from "../redact.js";
import { openDatabase } from "../sqlite.js";

export const DEFAULT_LOG = path.join(homedir(), ".mcp-firewall", "audit.db");
const MAX_ARGS = 20_000;
const MAX_ERROR = 1_000;

export interface AuditRow {
  id: number;
  time: string;
  session: string;
  tool: string;
  args: string;
  decision: "allow" | "deny" | "ask";
  rule: string | null;
  reason: string | null;
  /** What the human did, for "ask" decisions. */
  approval: ApprovalOutcome | null;
  /** Null while running, or if the firewall stopped before the call finished. */
  latency_ms: number | null;
  error: string | null;
}

export interface AuditFilter {
  tool?: string;
  decision?: string;
  session?: string;
  limit: number;
}

/** The decision log. Redacts everything itself, so callers cannot forget to. Every method throws on failure. */
export class AuditLog {
  readonly #db: Database.Database;

  private constructor(db: Database.Database) {
    this.#db = db;
  }

  static open(file: string): AuditLog {
    return new AuditLog(
      openDatabase(file, [
        `CREATE TABLE decisions (
          id INTEGER PRIMARY KEY, time TEXT NOT NULL, session TEXT NOT NULL, tool TEXT NOT NULL,
          args TEXT NOT NULL, decision TEXT NOT NULL, rule TEXT, reason TEXT, latency_ms REAL, error TEXT
        )`,
        "ALTER TABLE decisions ADD COLUMN approval TEXT",
      ]),
    );
  }

  static openReadOnly(file: string): AuditLog {
    return new AuditLog(new Database(file, { readonly: true, fileMustExist: true }));
  }

  /** Records a decision before it takes effect. Returns the row to pass to `finish`. */
  begin(entry: { session: string; tool: string; args: unknown; decision: string; rule: string | null; reason: string | null }): number {
    // Redact before cutting: a secret cut in half would no longer be recognised.
    const args = shorten(JSON.stringify(redactValue(entry.args)), MAX_ARGS);
    const { lastInsertRowid } = this.#db
      .prepare("INSERT INTO decisions (time, session, tool, args, decision, rule, reason) VALUES (?, ?, ?, ?, ?, ?, ?)")
      .run(new Date().toISOString(), entry.session, shorten(redactText(entry.tool), 256), args, entry.decision, entry.rule, entry.reason);
    return Number(lastInsertRowid);
  }

  /** Records what the human decided. Must succeed before an approved call runs. */
  approval(id: number, outcome: ApprovalOutcome): void {
    const { changes } = this.#db.prepare("UPDATE decisions SET approval = ? WHERE id = ?").run(outcome, id);
    if (changes !== 1) throw new Error("log entry disappeared");
  }

  finish(id: number, latencyMs: number, error: string | null): void {
    const text = error === null ? null : shorten(redactText(error), MAX_ERROR);
    const { changes } = this.#db.prepare("UPDATE decisions SET latency_ms = ?, error = ? WHERE id = ?").run(latencyMs, text, id);
    if (changes !== 1) throw new Error("log entry disappeared");
  }

  /** Newest first. In `tool`, "*" matches any run of characters. */
  recent(filter: AuditFilter): AuditRow[] {
    const where: string[] = [];
    const values: (string | number)[] = [];
    if (filter.tool !== undefined) {
      where.push("tool GLOB ?");
      values.push(filter.tool.replace(/[?[]/g, "[$&]"));
    }
    for (const column of ["decision", "session"] as const) {
      const value = filter[column];
      if (value === undefined) continue;
      where.push(`${column} = ?`);
      values.push(value);
    }
    const clause = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";
    return this.#db.prepare(`SELECT * FROM decisions ${clause} ORDER BY id DESC LIMIT ?`).all(...values, filter.limit) as AuditRow[];
  }

  close(): void {
    this.#db.close();
  }
}

function shorten(text: string, max: number): string {
  return text.length <= max ? text : `${text.slice(0, max)}... [${text.length - max} more characters]`;
}
