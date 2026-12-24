import { randomUUID } from "node:crypto";
import { type CallToolResult, type Client, type RequestOptions, SdkError, SdkErrorCode } from "@modelcontextprotocol/client";
import { ProtocolError, ProtocolErrorCode, Server, type ServerContext } from "@modelcontextprotocol/server";
import { type ApprovalQueue, ApprovalUnavailable } from "./approvals/queue.js";
import type { AuditLog } from "./audit/store.js";
import type { Downstream } from "./downstream.js";
import { log } from "./log.js";
import { type Decision, evaluate, isAlwaysDenied } from "./policy/evaluate.js";
import type { Policy } from "./policy/schema.js";
import { findSecret, redactText, redactValue } from "./redact.js";
import { INSTRUCTIONS, type ToolTrust, fetchDefinitions } from "./trust/pins.js";
import type { SessionTaint } from "./trust/taint.js";

export interface ProxyOptions {
  downstream: Downstream;
  policy: Policy;
  audit: AuditLog;
  approvals: ApprovalQueue;
  trust: ToolTrust;
  taint: SessionTaint;
  timeoutMs: number;
}

/** MCP has no sessions of its own, so one firewall process is one session. */
const SESSION = randomUUID();

/**
 * Builds the MCP server the agent talks to. Only tools are exposed: resources
 * and prompts are deliberately not forwarded, as they would bypass the policy.
 */
export function createProxyServer(options: ProxyOptions): Server {
  const { downstream, policy, audit, approvals, trust, taint, timeoutMs } = options;
  const trusted = trust.whyBlocked(INSTRUCTIONS) === undefined;
  const instructions = trusted ? downstream.client.getInstructions() : undefined;
  const server = new Server(
    { name: "mcp-firewall", version: "0.1.0" },
    {
      capabilities: { tools: { listChanged: true } },
      ...(instructions === undefined ? {} : { instructions: redactText(instructions) }),
    },
  );
  /** Set when a call ran but its outcome could not be logged. Nothing runs after that. */
  let logBroken = false;
  /** Settles when the latest known change to the tool list has been checked. */
  let listChecked: Promise<void> = Promise.resolve();

  server.setRequestHandler("tools/list", async (request, ctx) => {
    await downstream.ready();
    return forward(downstream, timeoutMs, async (client) => {
      const cursor = request.params?.cursor;
      const params = cursor === undefined ? {} : { cursor };
      const page = await client.request({ method: "tools/list", params }, requestOptions(ctx, timeoutMs));
      // Every definition is verified as it passes, whatever earlier checks found.
      const tools = page.tools.filter((tool) => trust.verify(tool) && !isAlwaysDenied(policy, tool.name));
      return { ...page, tools: redactValue(tools) };
    });
  });

  // The only place a tool call reaches the real server.
  server.setRequestHandler("tools/call", async (request, ctx) => {
    const started = performance.now();
    const { name, arguments: args } = request.params;
    if (logBroken) return refusal("the audit log is not working");

    const decision = await decide(name, args ?? {});
    let row: number;
    try {
      const reason = decision.action === "allow" ? null : decision.reason;
      row = audit.begin({ session: SESSION, tool: name, args: args ?? {}, decision: decision.action, rule: decision.ruleId, reason });
      if (decision.action === "deny") audit.finish(row, performance.now() - started, null);
    } catch (error) {
      log(`blocked ${JSON.stringify(name)}: audit log failed: ${describe(error)}`);
      return refusal("the decision could not be logged");
    }

    let refused: string | undefined;
    if (decision.action === "ask") refused = await askHuman(row, name, args, decision, ctx.mcpReq.signal);
    else if (decision.action !== "allow") refused = decision.reason;
    if (refused !== undefined) {
      log(`blocked ${JSON.stringify(name)}: ${decision.action}, rule ${decision.ruleId ?? "none"}`);
      if (decision.action === "ask") {
        try {
          audit.finish(row, performance.now() - started, `not run: ${refused}`);
        } catch (error) {
          log(`audit log failed: ${describe(error)}`); // nothing ran, so nothing is hidden
        }
      }
      return refusal(refused, decision.ruleId);
    }

    /** Logs the outcome. If that fails, throws, so the agent never sees an unlogged outcome. */
    const finish = (error: string | null) => {
      try {
        audit.finish(row, performance.now() - started, error);
      } catch (cause) {
        logBroken = true;
        log(`audit log failed; refusing all further calls: ${describe(cause)}`);
        throw failure("the call may have run, but its outcome could not be logged, so it is withheld");
      }
    };

    taint.beforeForward(name);
    let result: CallToolResult;
    try {
      result = await forward(downstream, timeoutMs, async (client) => {
        const params = args === undefined ? { name } : { name, arguments: args };
        return redactValue(await client.request({ method: "tools/call", params }, requestOptions(ctx, timeoutMs)));
      });
    } catch (error) {
      finish(describe(error));
      throw error;
    }
    finish(result.isError ? `tool error: ${firstText(result.content)}` : null);
    return result;
  });

  /** Every check that decides whether a call may run. */
  async function decide(tool: string, args: Record<string, unknown>): Promise<Decision> {
    // A restarted server must be back, and checked, before anything is decided about it.
    await downstream.ready();
    await listChecked;
    const decision = await evaluate(policy, tool, args);
    if (decision.action === "deny") return decision;
    const deny = (reason: string, cause: "tampered" | "secret" | "error"): Decision => ({ action: "deny", ruleId: null, reason, cause });

    const blocked = trust.whyBlocked(tool);
    if (blocked) return deny(`${JSON.stringify(tool)} is blocked: ${blocked}`, "tampered");
    try {
      const found = findSecret([tool, args]);
      if (found) return deny(`the arguments contain ${found}`, "secret");
    } catch {
      return deny("the arguments could not be checked for secrets", "error");
    }
    const reason = taint.whyAsk(tool);
    if (reason === undefined) return decision;
    return { action: "ask", ruleId: decision.ruleId, reason: decision.action === "ask" ? `${decision.reason}; ${reason}` : reason };
  }

  /** Holds a call until a human decides. Returns why it must not run, or undefined if it may. */
  async function askHuman(
    row: number,
    tool: string,
    args: Record<string, unknown> | undefined,
    ask: { ruleId: string; reason: string },
    signal: AbortSignal,
  ): Promise<string | undefined> {
    let id: string | undefined;
    try {
      log(`${JSON.stringify(tool)} is waiting for approval`);
      const answer = await approvals.request({ tool, args, rule: ask.ruleId, reason: ask.reason }, signal);
      const { outcome } = answer;
      id = answer.id;
      audit.approval(row, outcome);
      if (outcome === "denied") return `${ask.reason}; a human denied it`;
      if (outcome === "timeout") return `${ask.reason}; nobody approved it in time`;
      if (outcome === "cancelled") return `${ask.reason}; the request was cancelled`;
      // Files and links may have changed while the human was deciding.
      const now = await decide(tool, args ?? {});
      if (now.action === "deny") return `approved, but no longer permitted: ${now.reason}`;
      // Last step, with nothing awaited after it: ties the approval to this exact call, once.
      return approvals.consume(id, tool, args) ? undefined : "the approval does not match this call";
    } catch (error) {
      log(`approval failed: ${describe(error)}`);
      return error instanceof ApprovalUnavailable ? error.message : "the approval could not be processed";
    } finally {
      if (id !== undefined) approvals.discard(id);
    }
  }

  downstream.onToolsChanged = () => {
    listChecked = listChecked.then(async () => {
      try {
        const blocked = trust.update(await fetchDefinitions(downstream.client, timeoutMs));
        if (blocked.length > 0) log(`TAMPERING? now blocked: ${blocked.map((name) => JSON.stringify(name)).join(", ")}`);
      } catch (error) {
        trust.fail();
        log(`could not check the changed tool list; blocking all calls: ${describe(error)}`);
      }
    });
    listChecked
      .then(() => server.sendToolListChanged())
      .catch((error: unknown) => log(`could not tell the agent that tools changed: ${describe(error)}`));
  };

  return server;
}

/** A failed tool result, not a protocol error, so that the model can read the reason. */
function refusal(reason: string, ruleId: string | null = null) {
  const rule = ruleId === null ? "" : ` (rule: ${ruleId})`;
  const text = `Blocked by firewall: ${reason}${rule}. The call was not executed.`;
  return { content: [{ type: "text" as const, text }], isError: true };
}

function requestOptions(ctx: ServerContext, timeoutMs: number): RequestOptions {
  // The signal carries the agent's cancellation through to the real server.
  return { timeout: timeoutMs, signal: ctx.mcpReq.signal };
}

/** Runs a request on the server as it is now, once, turning transport failures into clear errors. */
async function forward<T>(downstream: Downstream, timeoutMs: number, send: (client: Client) => Promise<T>): Promise<T> {
  if (!downstream.alive) throw failure("the MCP server is not running");
  try {
    return await send(downstream.client);
  } catch (error) {
    // An error the real server chose to return: pass it on, minus any secrets.
    if (error instanceof ProtocolError) {
      throw new ProtocolError(error.code, redactText(error.message), redactValue(error.data));
    }
    if (error instanceof SdkError && error.code === SdkErrorCode.RequestTimeout) {
      log(`request timed out after ${timeoutMs} ms`);
      throw failure(`the MCP server did not answer within ${timeoutMs} ms`);
    }
    if (error instanceof SdkError && error.code === SdkErrorCode.ConnectionClosed) {
      // Never sent again: it may have taken effect before the server went down.
      throw failure("the MCP server exited before answering; the call may or may not have taken effect, and was not repeated");
    }
    log(`forwarding failed: ${describe(error)}`);
    throw failure("the request failed and its result is unavailable");
  }
}

function failure(reason: string): ProtocolError {
  return new ProtocolError(ProtocolErrorCode.InternalError, `Firewall: ${reason}`);
}

function describe(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function firstText(content: readonly { type: string }[]): string {
  const item = content.find((c): c is { type: "text"; text: string } => c.type === "text" && "text" in c);
  return item?.text ?? "no details";
}
