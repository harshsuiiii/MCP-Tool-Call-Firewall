import { execFile } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { findSecret, hideValue, redactText, redactValue } from "../src/redact.js";
import { ALLOW_ALL, CLI, ODD_SERVER, command, connect, newLog, outcome } from "./helpers.js";

// Deliberately unlike any known key format, so that only the exact value can be recognised.
const VALUE = 'plain old/fake+value "quoted" & more';
const NAME = "FAKE_SECRET_FOR_TEST";
const FORMS = [VALUE, Buffer.from(VALUE).toString("base64").replace(/=+$/, ""), encodeURIComponent(VALUE), JSON.stringify(VALUE).slice(1, -1)];

function run(args: string[], env: Record<string, string>) {
  return new Promise<{ code: number; stdout: string; stderr: string }>((resolve) => {
    const child = execFile(process.execPath, [CLI, ...args], { env: { ...process.env, ...env } }, (error, stdout, stderr) =>
      resolve({ code: typeof error?.code === "number" ? error.code : 0, stdout, stderr }),
    );
    child.stdin?.end();
  });
}
const start = (...flags: string[]) => [
  ...["--policy", ALLOW_ALL, "--log", newLog(), "--trust-file", newLog(), ...flags],
  ...["--", process.execPath, ODD_SERVER],
];

describe.concurrent("--pass-env", () => {
  it("gives the server the value, but shows it to neither the agent nor the log", async () => {
    const log = newLog();
    const client = await connect(command([ODD_SERVER], true, ["--pass-env", NAME], ALLOW_ALL, log), {}, { [NAME]: VALUE });
    const result = JSON.stringify(await outcome(client, "env_forms", {}));
    const error = JSON.stringify(await outcome(client, "env_forms", { as: "error" }));
    const sent = await Promise.all(FORMS.map((form) => outcome(client, "echo", { note: `x ${form} y` })));
    const clean = JSON.stringify(await outcome(client, "echo", { note: "harmless" }));
    await client.close();

    expect(result).toContain(`length ${VALUE.length}:`); // the server really has it
    expect(result.split(`[REDACTED:env:${NAME}]`).length - 1).toBeGreaterThanOrEqual(5);
    expect(error).toContain(`rejected key [REDACTED:env:${NAME}]`);
    for (const item of sent) expect(JSON.stringify(item)).toContain(`the arguments contain the value of ${NAME}`);
    expect(clean).toContain("harmless");

    const files = readdirSync(path.dirname(log)).filter((f) => f.startsWith(path.basename(log)));
    const stored = files.map((f) => readFileSync(path.join(path.dirname(log), f), "latin1")).join("");
    for (const form of FORMS) for (const place of [result, error, JSON.stringify(sent), stored]) expect(place).not.toContain(form);
  });

  it("passes only the variables that are named", async () => {
    const client = await connect(command([ODD_SERVER], true, ["--pass-env", "OTHER_FAKE"]), {}, { OTHER_FAKE: "something else", [NAME]: VALUE });
    expect(JSON.stringify(await outcome(client, "env_forms", {}))).toContain("length 0:");
    await client.close();
  });

  it("refuses a missing or empty variable", async () => {
    const [missing, empty] = await Promise.all([
      run(start("--pass-env", "MCPFW_NOT_SET"), {}),
      run(start("--pass-env", "MCPFW_EMPTY"), { MCPFW_EMPTY: "" }),
    ]);
    expect(missing).toMatchObject({ code: 2, stdout: "" });
    expect(missing.stderr).toContain("MCPFW_NOT_SET: this variable is not set");
    expect(empty.code).toBe(2);
  });

  it("refuses NAME=value without repeating the value", async () => {
    const { code, stdout, stderr } = await run(start("--pass-env", "KEY=my-fake-value"), {});
    expect(code).toBe(2);
    expect(stderr).toContain("only the name");
    expect(stdout + stderr).not.toContain("my-fake-value");
  });

  it("hides the value in messages the server prints, and works with the trust command", async () => {
    const trust = (...flags: string[]) => ["trust", "--trust-file", newLog(), ...flags, "--", process.execPath, ODD_SERVER];
    const { stdout, stderr, code } = await run(trust("--pass-env", NAME), { [NAME]: VALUE });
    expect(code).toBe(1); // nobody typed yes
    expect(stdout).toContain("NEW  env_forms");
    expect(stderr).toContain(`starting with key [REDACTED:env:${NAME}]`);
    expect(stdout + stderr).not.toContain(VALUE);
    expect((await run(trust("--pass-env", "MCPFW_NOT_SET"), {})).code).toBe(2);
  });
});

describe("hideValue", () => {
  it("handles short, numeric and multi-line values", () => {
    hideValue("SHORT", "eu");
    expect(redactText("neutral europe")).toBe("neutral europe");

    hideValue("PIN", "4711471147");
    expect(redactValue({ pin: 4711471147, other: 47 })).toEqual({ pin: "[REDACTED:env:PIN]", other: 47 });
    expect(findSecret({ pin: 4711471147 })).toBe("the value of PIN");

    hideValue("KEYFILE", "-----BEGIN FAKE KEY-----\nRkFLRUZBS0VGQUtF\r\nT1RIRVJGQUtFTElORQ\n-----END FAKE KEY-----");
    expect(redactText("line: T1RIRVJGQUtFTElORQ")).toBe("line: [REDACTED:env:KEYFILE]");
    expect(redactText("-----BEGIN FAKE KEY-----")).toBe("-----BEGIN FAKE KEY-----");
  });
  it("recognises each encoded form by itself", () => {
    const value = "~~~???>>>"; // its two base64 alphabets give different text
    hideValue("ENCODED", value);
    const forms = [value, "fn5+Pz8/Pj4+", "fn5-Pz8_Pj4-", "~~~%3F%3F%3F%3E%3E%3E"];
    for (const form of forms) expect(redactText(`x ${form} y`)).toBe("x [REDACTED:env:ENCODED] y");
  });
  it("prefers the longer of two overlapping values, and leaves no remainder", () => {
    hideValue("INNER", "overlapping");
    hideValue("OUTER", "overlapping-longer-$&-value");
    expect(redactText("a overlapping-longer-$&-value b overlapping c")).toBe("a [REDACTED:env:OUTER] b [REDACTED:env:INNER] c");
  });
});
