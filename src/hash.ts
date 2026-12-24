import { createHash } from "node:crypto";

/** SHA-256 of a JSON value. Property order does not matter; everything else does. */
export function canonicalHash(value: unknown): string {
  return createHash("sha256").update(JSON.stringify(sortKeys(value ?? null))).digest("hex");
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (typeof value !== "object" || value === null) return value;
  // Pairs, not an object: objects reorder number-like names and treat "__proto__" specially.
  const pairs = Object.entries(value).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return { object: pairs.map(([key, item]) => [key, sortKeys(item)]) };
}
