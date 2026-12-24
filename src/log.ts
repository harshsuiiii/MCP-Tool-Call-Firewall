import { redactText } from "./redact.js";

/** Makes control, invisible and look-alike space characters visible, so text cannot disguise itself. */
export function printable(text: string): string {
  return text.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]|(?! )\p{Zs}/gu, (c) => `\\u{${c.codePointAt(0)?.toString(16)}}`);
}

/** Diagnostics go to stderr only: stdout belongs to the MCP protocol. */
export function log(message: string): void {
  const lines = redactText(message).split("\n").map(printable);
  process.stderr.write(`[mcp-firewall] ${lines.join("\n")}\n`);
}
