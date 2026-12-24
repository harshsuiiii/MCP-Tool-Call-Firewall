/**
 * Finds secrets by their shape. This reduces leaks; it cannot rule them out:
 * encoded, split or unusual secrets are not recognised.
 *
 * Patterns avoid open-ended repeats before their fixed part, so that hostile
 * multi-megabyte text cannot make them slow.
 */
interface Pattern {
  kind: string;
  regex: RegExp;
  /** The part to keep, when only some of the match is secret. */
  keep?: string;
}

/** Distinctive formats, precise enough to block a call over. */
const SECRETS: Pattern[] = [
  {
    kind: "private-key",
    // Without an END line, everything after BEGIN is treated as the key.
    regex: /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|$)/g,
  },
  { kind: "aws-access-key", regex: /(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])/g },
  { kind: "github-token", regex: /gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}/g },
  { kind: "gitlab-token", regex: /glpat-[A-Za-z0-9_-]{20,}/g },
  { kind: "slack-token", regex: /xox[abeprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{20,}/g },
  { kind: "stripe-key", regex: /(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g },
  // Used by several AI services. The digit requirement avoids ordinary hyphenated words.
  { kind: "api-key", regex: /(?<![A-Za-z0-9_-])sk-(?=[A-Za-z_-]*\d)[A-Za-z0-9_-]{20,}/g },
  { kind: "google-api-key", regex: /AIza[A-Za-z0-9_-]{35}/g },
  { kind: "npm-token", regex: /npm_[A-Za-z0-9]{36}/g },
  { kind: "jwt", regex: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g },
  { kind: "url-password", regex: /(:\/\/[^\s:@/]{0,256}:)[^\s@/]{3,256}(?=@)/g, keep: "$1" },
];

const NAME = "(?:password|passwd|passphrase|secret|(?:api|access|secret|private|auth)[_-]?key|(?<!(?:page|next|continuation|sync)[_-]?)token|credentials?)";

/** Likely secrets. Hidden from results and the log, but too vague to block a call over. */
const HINTS: Pattern[] = [
  { kind: "authorization", regex: /((?:bearer|basic)\s{1,4})(?=[^\s\d]{0,64}\d)[A-Za-z0-9._~+/-]{16,}=*/gi, keep: "$1" },
  // password: "...", 'api_key' = '...' (also when the quotes are escaped)
  { kind: "assignment", regex: new RegExp(`(${NAME}\\\\?["']?\\s{0,4}[:=]\\s{0,4}\\\\?["'])[^"'\\r\\n\\\\]{4,}`, "gi"), keep: "$1" },
  // PASSWORD=value, as in .env files
  { kind: "assignment", regex: new RegExp(`(${NAME}=)(?![\\s"'\\[\\\\])[^\\s"'()&;,]{6,}`, "gi"), keep: "$1" },
  // password: value, only when the value contains a digit, to leave code and prose alone
  { kind: "assignment", regex: new RegExp(`(${NAME}\\s{0,4}[:=]\\s{0,4})(?=[^\\s"'()&;,\\d]{0,64}\\d)(?!\\[REDACTED)[^\\s"'()&;,]{6,}`, "gi"), keep: "$1" },
];

/** Names whose whole value is treated as secret in structured data. */
const SECRET_NAME = new RegExp(`${NAME}$|^authorization$`, "i");
const MARKER = "[REDACTED:";

/** Shorter values, such as "eu" or "true", would match all over ordinary text. */
export const MIN_HIDDEN_LENGTH = 8;
/** Exact values known to be secret, longest first so that no part of one is left over. */
const known: { name: string; text: string }[] = [];

/** From now on, treats this value as a secret, whatever it looks like. */
export function hideValue(name: string, value: string): void {
  const base64 = Buffer.from(value).toString("base64").replace(/=+$/, "");
  const forms = [
    value,
    value.trim(),
    base64,
    base64.replaceAll("+", "-").replaceAll("/", "_"),
    encodeURIComponent(value),
    JSON.stringify(value).slice(1, -1),
    // Output is often handled line by line. Lines like "-----BEGIN KEY-----" are not
    // secret, and hiding them would stop other keys from being recognised.
    ...value.split(/\r?\n/).map((line) => line.trim()).filter((line) => line.length >= 16 && !line.startsWith("-----")),
  ];
  for (const text of new Set(forms)) if (text.length >= MIN_HIDDEN_LENGTH) known.push({ name, text });
  known.sort((a, b) => b.text.length - a.text.length);
}

export function redactText(text: string): string {
  let result = text;
  for (const secret of known) result = result.replaceAll(secret.text, () => `${MARKER}env:${secret.name}]`);
  for (const { kind, regex, keep = "" } of [...SECRETS, ...HINTS]) {
    result = result.replace(regex, `${keep}${MARKER}${kind}]`);
  }
  return result;
}

/** A redacted copy of any JSON value, including its property names. */
export function redactValue<T>(value: T): T {
  return redactAny(value, false) as T;
}

function redactAny(value: unknown, secretName: boolean): unknown {
  if (typeof value === "string") return secretName && value !== "" ? `${MARKER}named-secret]` : redactText(value);
  if (typeof value === "number") return known.some(({ text }) => text === String(value)) ? redactText(String(value)) : value;
  if (Array.isArray(value)) return value.map((item) => redactAny(item, secretName));
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [redactText(key), redactAny(item, SECRET_NAME.test(key))]),
    );
  }
  return value;
}

/** Why this value must not be sent to a tool, or undefined if it looks clean. */
export function findSecret(value: unknown): string | undefined {
  if (typeof value === "number") return findSecret(String(value));
  if (typeof value === "string") {
    const secret = known.find(({ text }) => value.includes(text));
    if (secret) return `the value of ${secret.name}`;
    // Writing back a redacted file would destroy the real secret in it.
    if (value.includes(MARKER)) return "a redaction marker, which would overwrite the real value";
    const found = SECRETS.find(({ regex }) => value.search(regex) !== -1);
    return found && `what looks like a secret (${found.kind})`;
  }
  if (typeof value !== "object" || value === null) return undefined;
  for (const [key, item] of Object.entries(value)) {
    const found = findSecret(key) ?? findSecret(item);
    if (found) return found;
  }
  return undefined;
}
