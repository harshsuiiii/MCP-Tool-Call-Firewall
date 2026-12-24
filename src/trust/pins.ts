import { homedir } from "node:os";
import path from "node:path";
import type { Client, Tool } from "@modelcontextprotocol/client";
import type Database from "better-sqlite3";
import { canonicalHash } from "../hash.js";
import { redactValue } from "../redact.js";
import { openDatabase } from "../sqlite.js";

export const DEFAULT_TRUST_FILE = path.join(homedir(), ".mcp-firewall", "trust.db");
/** The server's instructions reach the agent too, so they are pinned like a tool with an empty name. */
export const INSTRUCTIONS = "";
const MAX_PAGES = 100;

export type Definition = Tool | { name: typeof INSTRUCTIONS; instructions: string };
export interface Pin {
  tool: string;
  hash: string;
  /** Redacted copy, only for showing a human what changed. */
  definition: string;
}

/** Everything the server says about itself that the agent would read. */
export async function fetchDefinitions(client: Client, timeout: number): Promise<Definition[]> {
  const definitions: Definition[] = [];
  const instructions = client.getInstructions();
  if (instructions !== undefined) definitions.push({ name: INSTRUCTIONS, instructions });
  let cursor: string | undefined;
  for (let page = 0; page < MAX_PAGES; page++) {
    const params = cursor === undefined ? {} : { cursor };
    const result = await client.request({ method: "tools/list", params }, { timeout });
    definitions.push(...result.tools);
    cursor = result.nextCursor;
    if (cursor === undefined) return definitions;
  }
  throw new Error("the tool list never ends");
}

/** Stores the definitions a human has trusted, per server command line. */
export class TrustStore {
  readonly #db: Database.Database;

  constructor(file: string) {
    this.#db = openDatabase(file, [
      `CREATE TABLE servers (server TEXT PRIMARY KEY, trusted_at TEXT NOT NULL);
       CREATE TABLE pins (server TEXT NOT NULL, tool TEXT NOT NULL, hash TEXT NOT NULL, definition TEXT NOT NULL,
         PRIMARY KEY (server, tool));`,
    ]);
  }

  /** Hashed, because command lines sometimes contain secrets. */
  static serverId(command: string, args: string[]): string {
    return canonicalHash([command, ...args]);
  }

  /** Undefined if this server has never been trusted. */
  load(server: string): Pin[] | undefined {
    if (!this.#db.prepare("SELECT 1 FROM servers WHERE server = ?").get(server)) return undefined;
    return this.#db.prepare("SELECT tool, hash, definition FROM pins WHERE server = ? ORDER BY tool").all(server) as Pin[];
  }

  /** Trusts exactly these definitions, replacing any earlier ones. */
  save(server: string, definitions: Definition[]): Pin[] {
    const pins = new Map<string, Pin>();
    for (const definition of definitions) {
      const pin = toPin(definition);
      const twin = pins.get(pin.tool);
      if (twin && twin.hash !== pin.hash) throw new Error(`the server defines ${JSON.stringify(pin.tool)} twice, differently`);
      pins.set(pin.tool, pin);
    }
    this.#db.transaction(() => {
      this.#db.prepare("INSERT OR REPLACE INTO servers VALUES (?, ?)").run(server, new Date().toISOString());
      this.#db.prepare("DELETE FROM pins WHERE server = ?").run(server);
      const insert = this.#db.prepare("INSERT INTO pins VALUES (?, ?, ?, ?)");
      for (const pin of pins.values()) insert.run(server, pin.tool, pin.hash, pin.definition);
    }).immediate();
    return [...pins.values()];
  }

  close(): void {
    this.#db.close();
  }
}

export function toPin(definition: Definition): Pin {
  return { tool: definition.name, hash: canonicalHash(definition), definition: JSON.stringify(redactValue(definition), null, 2) };
}

/** Compares what the server says now with what was trusted. */
export class ToolTrust {
  readonly #trusted: Map<string, string>;
  /** Stays for the life of the process: a tool that changes back is still suspicious. */
  readonly #blocked = new Map<string, string>();
  #listed = new Set<string>();
  #failed = false;

  constructor(pins: Pin[]) {
    this.#trusted = new Map(pins.map((pin) => [pin.tool, pin.hash]));
  }

  /** Checks one definition. False means the agent must not see it. */
  verify(definition: Definition): boolean {
    const trusted = this.#trusted.get(definition.name);
    if (trusted === undefined) this.#blocked.set(definition.name, "it was added after the server was trusted");
    else if (trusted !== canonicalHash(definition)) this.#blocked.set(definition.name, "its definition changed after it was trusted");
    return !this.#blocked.has(definition.name);
  }

  /** Takes in the server's complete current list. Returns the names newly blocked by it. */
  update(definitions: Definition[]): string[] {
    const before = new Set(this.#blocked.keys());
    for (const definition of definitions) this.verify(definition);
    this.#listed = new Set(definitions.map((definition) => definition.name));
    this.#failed = false;
    return [...this.#blocked.keys()].filter((name) => !before.has(name));
  }

  /** The current list is unknown, so nothing can be trusted until the next `update`. */
  fail(): void {
    this.#failed = true;
  }

  /** Why this tool must not be used, or undefined if it is as trusted. */
  whyBlocked(name: string): string | undefined {
    if (this.#failed) return "the server's tool list could not be checked";
    const reason = this.#blocked.get(name);
    if (reason !== undefined) return `${reason}; a human must approve it with "mcp-firewall trust"`;
    return this.#listed.has(name) ? undefined : "the server does not list this tool";
  }
}
