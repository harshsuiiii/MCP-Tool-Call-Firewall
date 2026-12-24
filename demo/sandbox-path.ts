import { lstat, realpath } from "node:fs/promises";
import path from "node:path";

/** True when `target` is `root` itself or somewhere below it. Purely lexical. */
function isInside(root: string, target: string): boolean {
  const rel = path.relative(root, target);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

async function exists(target: string): Promise<boolean> {
  try {
    // lstat, not stat: a dangling link must count as existing, otherwise a
    // write to it would follow the link and create a file outside the sandbox.
    await lstat(target);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw error;
  }
}

/**
 * Turns a user-supplied path into a real path inside `root`, or throws.
 * `root` must already be a real (symlink-free) path.
 *
 * The file itself may not exist yet; its nearest existing parent is resolved
 * instead, so links in the parent directories cannot be used to escape.
 */
export async function resolveInSandbox(root: string, userPath: string): Promise<string> {
  if (userPath.includes("\0")) throw new Error("Path contains a null byte");

  const lexical = path.resolve(root, userPath);
  // Checked before touching the disk: merely opening a UNC path on Windows
  // can send the user's credentials to a remote host.
  if (!isInside(root, lexical)) throw new Error("Path is outside the sandbox");
  // On Windows "file.txt:name" addresses a hidden alternate data stream.
  if (process.platform === "win32" && path.relative(root, lexical).includes(":")) {
    throw new Error("Path contains an invalid ':'");
  }

  let existing = lexical;
  const missing: string[] = [];
  while (!(await exists(existing))) {
    missing.unshift(path.basename(existing));
    existing = path.dirname(existing);
  }

  const resolved = path.join(await realpath(existing), ...missing);
  if (!isInside(root, resolved)) throw new Error("Path is outside the sandbox");
  return resolved;
}
