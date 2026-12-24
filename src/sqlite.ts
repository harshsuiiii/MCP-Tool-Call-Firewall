import { chmodSync, mkdirSync } from "node:fs";
import path from "node:path";
import Database from "better-sqlite3";

/**
 * Opens or creates a private database file. `steps[n]` upgrades it from
 * version n to n + 1, so all of them together create it from nothing.
 */
export function openDatabase(file: string, steps: string[]): Database.Database {
  mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const db = new Database(file, { timeout: 2000 });
  try {
    chmodSync(file, 0o600); // no effect on Windows, where the user profile is already private
    db.pragma("journal_mode = WAL");
    db.pragma("synchronous = FULL");
    db.transaction(() => {
      const version = Number(db.pragma("user_version", { simple: true }));
      if (version > steps.length) throw new Error(`${path.basename(file)} was made by a newer version`);
      for (const step of steps.slice(version)) db.exec(step);
      db.pragma(`user_version = ${steps.length}`);
    }).immediate();
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}
