import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { once } from "node:events";
import { type IncomingMessage, type ServerResponse, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import * as z from "zod";
import { log } from "../log.js";
import { PAGE, PAGE_CSP } from "./page.js";
import type { ApprovalQueue } from "./queue.js";

const HOST = "127.0.0.1";
const MAX_BODY = 1024;
const decisionSchema = z.strictObject({ id: z.string(), hash: z.string(), approve: z.boolean() });

export interface ApprovalPage {
  /** Contains the token. Whoever has it can approve calls, so the agent must never see it. */
  url: string;
  close(): void;
}

export async function startApprovalPage(queue: ApprovalQueue, port: number): Promise<ApprovalPage> {
  const token = randomBytes(32).toString("base64url");
  let origin = "";

  const server = createServer((request, response) => {
    handle(request, response).catch((error: unknown) => {
      log(`approval page error: ${error instanceof Error ? error.message : String(error)}`);
      if (!response.headersSent) send(response, 500, { error: "internal error" });
      else response.destroy();
    });
  });

  async function handle(request: IncomingMessage, response: ServerResponse): Promise<void> {
    // Stops a hostile site that points its own domain name at 127.0.0.1.
    if (`http://${request.headers.host}` !== origin) return send(response, 403, { error: "wrong host" });

    const route = `${request.method} ${request.url}`;
    if (route === "GET /") {
      response.writeHead(200, { ...HEADERS, "Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": PAGE_CSP });
      response.end(PAGE);
      return;
    }

    // Another site cannot add this header without permission, which is never given.
    if (!sameText(request.headers.authorization ?? "", `Bearer ${token}`)) {
      return send(response, 401, { error: "wrong token" });
    }
    if (route === "GET /api/pending") return send(response, 200, { approvals: queue.pending() });
    if (route !== "POST /api/decide") return send(response, 404, { error: "not found" });

    if (request.headers.origin !== origin) return send(response, 403, { error: "wrong origin" });
    if (request.headers["content-type"] !== "application/json") return send(response, 415, { error: "expected JSON" });
    const decision = await readDecision(request);
    if (!decision) return send(response, 400, { error: "invalid request" });
    const accepted = queue.decide(decision.id, decision.hash, decision.approve);
    send(response, accepted ? 200 : 409, accepted ? { ok: true } : { error: "this call is no longer waiting" });
  }

  server.listen(port, HOST);
  await once(server, "listening"); // rejects if the port cannot be used
  server.on("error", (error) => log(`approval page error: ${error.message}`));
  origin = `http://${HOST}:${(server.address() as AddressInfo).port}`;

  return {
    url: `${origin}/#${token}`,
    close: () => {
      server.close();
      server.closeAllConnections();
    },
  };
}

const HEADERS = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Cross-Origin-Opener-Policy": "same-origin",
};

function send(response: ServerResponse, status: number, body: object): void {
  response.writeHead(status, { ...HEADERS, "Content-Type": "application/json", "Content-Security-Policy": "default-src 'none'" });
  response.end(JSON.stringify(body));
}

async function readDecision(request: IncomingMessage) {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > MAX_BODY) return undefined;
    chunks.push(chunk);
  }
  try {
    return decisionSchema.parse(JSON.parse(Buffer.concat(chunks).toString("utf8")));
  } catch {
    return undefined;
  }
}

/** Compares without revealing, through timing, how much of the text was right. */
function sameText(a: string, b: string): boolean {
  const digest = (text: string) => createHash("sha256").update(text).digest();
  return timingSafeEqual(digest(a), digest(b));
}
