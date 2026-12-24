import { describe, expect, it } from "vitest";
import { findSecret, redactText, redactValue } from "../src/redact.js";
import { FAKE } from "./helpers.js";

describe("redactText", () => {
  it.each(Object.entries(FAKE))("removes a %s and keeps the text around it", (kind, secret) => {
    const result = redactText(`before ${secret} after`);
    expect(result).toContain(`[REDACTED:${kind}]`);
    expect(result).toMatch(/^before .* after$/s);
    expect(result).not.toContain(kind === "url-password" ? "fakepassword" : secret);
  });
  it("removes every occurrence, and a private key that is cut off", () => {
    const token = FAKE["github-token"];
    expect(redactText(`${token},${token}`)).toBe("[REDACTED:github-token],[REDACTED:github-token]");
    expect(redactText("x\n-----BEGIN RSA PRIVATE KEY-----\nRkFLRQ==\nRkFLRQ==")).toBe("x\n[REDACTED:private-key]");
  });
  it.each([
    ["DB_PASSWORD=fakefakefake", "fakefakefake"],
    ['{"api_key": "fake value"}', "fake value"],
    ['{\\"password\\": \\"fakefake\\"}', "fakefake"],
    ["client_secret: fake1234", "fake1234"],
    ["Authorization: Bearer fake0fake0fake0fake0", "fake0fake0"],
  ])("hides the value in %s", (text, secret) => {
    expect(redactText(text)).toContain("[REDACTED:");
    expect(redactText(text)).not.toContain(secret);
  });
  it.each([
    "const token = getToken();",
    "password: string;",
    "Enter your password: it must be long",
    "a basic internationalization guide",
    "sk-learn-style-hyphenated-names-are-fine",
    "https://example.com:8080/path?next=a@b.c",
    "page_token=abcdefgh1234",
    "sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  ])("leaves %j alone", (text) => expect(redactText(text)).toBe(text));
  it("is stable when applied twice", () => {
    const text = Object.values(FAKE).join("\n") + "\nDB_PASSWORD=fakefakefake\ntoken: fake1234";
    expect(redactText(redactText(text))).toBe(redactText(text));
  });
  it("stays fast on hostile text", () => {
    const pieces = ["eyJ", "a", "sk-", "-----BEGIN ", "://a", "password", "token=", "bearer ", "ghp_", "-----BEGIN PRIVATE KEY-----"];
    for (const piece of pieces) {
      const text = piece.repeat(Math.ceil(1_000_000 / piece.length));
      const start = performance.now();
      redactText(text);
      expect(performance.now() - start, piece).toBeLessThan(2000);
    }
  });
});

describe("redactValue", () => {
  it("covers nested values, property names and secretly named fields", () => {
    const token = FAKE["github-token"];
    const input = { a: [{ b: token }], [token]: 1, password: "x", access_token: ["y"], nextPageToken: "z", count: 3, none: null };
    const result = redactValue(input);
    expect(JSON.stringify(result)).not.toContain(token);
    expect(result).toMatchObject({ password: "[REDACTED:named-secret]", access_token: ["[REDACTED:named-secret]"], nextPageToken: "z", count: 3, none: null });
    expect(input.password).toBe("x");
  });
});

describe("findSecret", () => {
  it.each(Object.entries(FAKE))("finds a %s", (kind, secret) => {
    expect(findSecret({ a: ["ok", { b: `x ${secret}` }] })).toContain(kind);
  });
  it("finds secrets in names, and redaction markers", () => {
    expect(findSecret({ [FAKE["github-token"]]: 1 })).toContain("github-token");
    expect(findSecret({ content: redactText(FAKE.jwt) })).toContain("redaction marker");
  });
  it("does not block vague hints or clean values", () => {
    expect(findSecret({ password: "hunter2hunter2", n: 1, t: true, z: null, s: "DB_PASSWORD=fakefakefake" })).toBeUndefined();
  });
});
