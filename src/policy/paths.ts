import { lstat, realpath } from "node:fs/promises";
import path from "node:path";

const WINDOWS = process.platform === "win32";

/** Safe to show to the agent: never contains a resolved path. */
export class PathError extends Error {}

/** True when `target` is `folder` or below it. Both must be canonical. */
export function isInside(folder: string, target: string): boolean {
  const rel = path.relative(folder, target);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

/**
 * The real location `input` refers to, with `..` and links resolved. Parts
 * that do not exist yet are kept as written. Throws PathError on anything that
 * another program might read differently from us.
 */
export async function canonicalPath(base: string, input: string): Promise<string> {
  rejectAmbiguous(input);
  const lexical = path.resolve(base, input);
  if (WINDOWS) rejectWindowsForms(lexical);
  try {
    const resolved = await walk(path.parse(lexical).root, segments(lexical));
    if (segments(input).includes("..")) {
      // Is "link/../x" next to the link, or next to the link's target?
      // Programs disagree, so accept ".." only when both readings agree.
      const start = path.isAbsolute(input) ? path.parse(lexical).root : await realpath(base);
      if (path.relative(resolved, await walk(start, segments(input))) !== "") {
        throw new PathError("uses '..' after a link");
      }
    }
    return resolved;
  } catch (error) {
    if (error instanceof PathError) throw error;
    throw new PathError(`could not be resolved (${(error as NodeJS.ErrnoException).code ?? "unknown error"})`);
  }
}

function segments(value: string): string[] {
  const rest = value.slice(path.parse(value).root.length);
  return rest.split(WINDOWS ? /[\\/]+/ : /\/+/).filter((part) => part !== "" && part !== ".");
}

/** Follows the path one part at a time, resolving each link as it is met. */
async function walk(start: string, parts: string[]): Promise<string> {
  let current = start;
  for (const part of parts) {
    if (part === "..") {
      current = path.dirname(current);
      continue;
    }
    const next = path.join(current, part);
    // A dangling link exists for lstat but fails in realpath, so it is refused
    // rather than mistaken for a new file.
    current = (await exists(next)) ? await realpath(next) : next;
  }
  return current;
}

async function exists(target: string): Promise<boolean> {
  try {
    await lstat(target);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw error;
  }
}

function rejectAmbiguous(input: string): void {
  if (input === "") throw new PathError("is empty");
  if (input.includes("\0")) throw new PathError("contains a null byte");
  if (input.startsWith("~")) throw new PathError("starts with '~'");
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(input) || /^file:/i.test(input)) throw new PathError("is a URL, not a path");
  if (WINDOWS && /^[a-z]:(?![\\/])/i.test(input)) throw new PathError("has a drive letter but is not absolute");
}

function rejectWindowsForms(lexical: string): void {
  // Checked before touching the disk: opening a network path can send credentials.
  if (lexical.startsWith("\\\\")) throw new PathError("is a network or device path");
  for (const part of segments(lexical)) {
    if (part.includes(":")) throw new PathError("contains ':'");
    // Many Windows programs drop these, so "x.env." may open "x.env".
    if (/[. ]$/.test(part)) throw new PathError("has a part ending in a dot or space");
  }
}
