import { createHash } from "node:crypto";

/**
 * The page holds no data and no secret. Its script reads the token from the
 * URL fragment, which browsers never send anywhere, and passes it in a header.
 * All data is inserted with textContent, so it is never parsed as HTML.
 */
const SCRIPT = `
"use strict";
const token = location.hash.slice(1);
const list = document.getElementById("list");
const status = document.getElementById("status");
const cards = new Map();

async function api(path, body) {
  const response = await fetch(path, {
    method: body ? "POST" : "GET",
    headers: { Authorization: "Bearer " + token, ...(body ? { "Content-Type": "application/json" } : {}) },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  if (response.status === 401) throw new Error("Wrong or missing token. Open the full link printed by the firewall.");
  return response;
}
function element(tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}
function close(card, text) {
  card.open = false;
  card.approve.disabled = card.deny.disabled = true;
  card.state.textContent = text;
  card.root.classList.add("closed");
}
function add(item) {
  const card = { open: true, root: element("section", "") };
  const buttons = element("div", "", "buttons");
  card.approve = element("button", "Approve once", "approve");
  card.deny = element("button", "Deny", "deny");
  card.state = element("span", "", "state");
  card.expiresAt = item.expiresAt;
  const decide = async (approve) => {
    card.approve.disabled = card.deny.disabled = true;
    try {
      const response = await api("/api/decide", { id: item.id, hash: item.hash, approve });
      close(card, response.ok ? (approve ? "Approved" : "Denied") : "No longer waiting: nothing was approved");
    } catch (error) {
      card.approve.disabled = card.deny.disabled = false;
      status.textContent = error.message;
    }
  };
  card.approve.onclick = () => decide(true);
  card.deny.onclick = () => decide(false);
  buttons.append(card.approve, card.deny, card.state);
  card.root.append(element("h2", item.tool), element("p", item.reason + " (rule: " + item.rule + ")"), element("pre", item.args), buttons);
  // Always added at the end, and finished cards stay in place, so that a
  // button never moves under the pointer just before a click.
  list.append(card.root);
  cards.set(item.id, card);
}
async function refresh() {
  try {
    const { approvals } = await (await api("/api/pending")).json();
    const waiting = new Set(approvals.map((item) => item.id));
    for (const item of approvals) if (!cards.has(item.id)) add(item);
    for (const [id, card] of cards) {
      if (!card.open || card.approve.disabled) continue;
      if (!waiting.has(id)) close(card, "Expired or cancelled: the call was not run");
      else card.state.textContent = Math.max(0, Math.ceil((card.expiresAt - Date.now()) / 1000)) + " s left";
    }
    status.textContent = waiting.size ? waiting.size + " waiting for you" : "Nothing is waiting for approval.";
    document.title = (waiting.size ? "(" + waiting.size + ") " : "") + "MCP firewall approvals";
  } catch (error) {
    status.textContent = error instanceof TypeError ? "The firewall is not running." : error.message;
  }
  setTimeout(refresh, 1000);
}
refresh();
`;

const STYLE = `
:root { color-scheme: light dark; }
body { font: 16px/1.5 system-ui, sans-serif; max-width: 48rem; margin: 2rem auto; padding: 0 1rem; }
section { border: 1px solid #888; border-radius: 8px; padding: 1rem; margin: 1rem 0; }
section.closed { opacity: 0.6; }
h2 { margin: 0; font-family: ui-monospace, monospace; font-size: 1.1rem; overflow-wrap: anywhere; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; border: 1px solid #8886; border-radius: 4px; padding: 0.75rem; }
button { font: inherit; padding: 0.4rem 1rem; margin-right: 0.5rem; border-radius: 6px; border: 1px solid #888; cursor: pointer; }
button:disabled { cursor: default; opacity: 0.5; }
`;

const hash = (text: string) => `'sha256-${createHash("sha256").update(text).digest("base64")}'`;

export const PAGE = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>MCP firewall approvals</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>${STYLE}</style></head>
<body><h1>MCP firewall approvals</h1>
<p id="status" role="status">Loading...</p><main id="list"></main>
<script>${SCRIPT}</script></body></html>`;

export const PAGE_CSP = [
  "default-src 'none'",
  `script-src ${hash(SCRIPT)}`,
  `style-src ${hash(STYLE)}`,
  "connect-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join("; ");
