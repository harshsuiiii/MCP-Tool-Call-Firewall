#!/usr/bin/env node
import { parseArgs } from "node:util";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { ApprovalQueue } from "./approvals/queue.js";
import { type ApprovalPage, startApprovalPage } from "./approvals/web.js";
import { AuditLog, DEFAULT_LOG } from "./audit/store.js";
import { VIEW_USAGE, viewLog } from "./audit/view.js";
import { Downstream } from "./downstream.js";
import { passedEnvironment } from "./env.js";
import { log } from "./log.js";
import { toolMatches } from "./policy/evaluate.js";
import { loadPolicy } from "./policy/load.js";
import { canonicalPath, isInside } from "./policy/paths.js";
import type { Policy } from "./policy/schema.js";
import { createProxyServer } from "./proxy.js";
import { reviewTrust } from "./trust/command.js";
import { DEFAULT_TRUST_FILE, INSTRUCTIONS, ToolTrust, TrustStore, fetchDefinitions } from "./trust/pins.js";
import { SessionTaint } from "./trust/taint.js";

const USAGE = `Usage: mcp-firewall --policy <file> [options] -- <command> [args...]
  --log <file>                 where decisions are logged (default ${DEFAULT_LOG})
  --trust-file <file>          where trusted tool definitions are kept (default ${DEFAULT_TRUST_FILE})
  --pass-env <NAME>            hand this variable to the server and hide its value (repeatable)
  --timeout-ms <n>             limit for server startup and for each call (default 60000)
  --max-restarts <n>           restarts of a crashed server allowed within 10 minutes (default 5, 0 for never)
  --approval-timeout-ms <n>    how long a call waits for a human (default 50000)
  --approval-port <n>          port of the approval page (default: any free port)

Other commands:
  mcp-firewall log              show recent decisions
  mcp-firewall trust [--trust-file <file>] [--pass-env <NAME>] -- <command> [args...]
                                review and approve changed tool definitions`;
/** setTimeout silently fires at once above this value. */
const MAX_TIMEOUT_MS = 2 ** 31 - 1;

function wholeNumber(name: string, value: string, min: number, max: number): number {
  const number = Number(value);
  if (!/^\d+$/.test(value) || number < min || number > max) throw new Error(`--${name} must be a whole number from ${min} to ${max}`);
  return number;
}

function parseCommandLine(argv: string[], needsPolicy: boolean) {
  const split = argv.indexOf("--");
  if (split === -1) throw new Error("missing '--' before the server command");
  const { values } = parseArgs({
    args: argv.slice(0, split),
    options: {
      policy: { type: "string" },
      log: { type: "string", default: DEFAULT_LOG },
      "trust-file": { type: "string", default: DEFAULT_TRUST_FILE },
      "pass-env": { type: "string", multiple: true, default: [] },
      "timeout-ms": { type: "string", default: "60000" },
      "max-restarts": { type: "string", default: "5" },
      // Below the 60 s after which many MCP clients give up on a call.
      "approval-timeout-ms": { type: "string", default: "50000" },
      "approval-port": { type: "string", default: "0" },
    },
    strict: true,
  });
  if (needsPolicy && !values.policy) throw new Error("missing --policy");
  const [command, ...args] = argv.slice(split + 1);
  if (!command) throw new Error("missing server command");
  return {
    policyFile: values.policy ?? "",
    logFile: values.log,
    trustFile: values["trust-file"],
    env: passedEnvironment(values["pass-env"]),
    command,
    args,
    timeoutMs: wholeNumber("timeout-ms", values["timeout-ms"], 1, MAX_TIMEOUT_MS),
    maxRestarts: wholeNumber("max-restarts", values["max-restarts"], 0, 100),
    approvalTimeoutMs: wholeNumber("approval-timeout-ms", values["approval-timeout-ms"], 1, MAX_TIMEOUT_MS),
    approvalPort: wholeNumber("approval-port", values["approval-port"], 0, 65_535),
  };
}

const message = (error: unknown) => (error instanceof Error ? error.message : String(error));

/** Resolves one of our own files, refusing a place the agent could reach through its file tools. */
async function ownFile(file: string, policy: Policy): Promise<string> {
  const target = await canonicalPath(process.cwd(), file);
  if (isInside(policy.base_dir, target)) throw new Error("it must be outside the policy's base_dir");
  return target;
}

/** Checks the server's tools against the trusted ones, trusting them if this server is new. */
async function checkTools(downstream: Downstream, store: TrustStore, policy: Policy, options: ReturnType<typeof parseCommandLine>): Promise<ToolTrust> {
  const server = TrustStore.serverId(options.command, options.args);
  const definitions = await fetchDefinitions(downstream.client, options.timeoutMs);
  let pins = store.load(server);
  if (!pins) {
    pins = store.save(server, definitions);
    log(`first use of this server: trusting its ${pins.length} definitions as they are now`);
  }
  const trust = new ToolTrust(pins);
  const show = (name: string) => (name === INSTRUCTIONS ? "server instructions" : JSON.stringify(name));
  const blocked = trust.update(definitions);
  if (blocked.length > 0) log(`TAMPERING? blocked until you approve them with "mcp-firewall trust": ${blocked.map(show).join(", ")}`);

  // After a crash, the same check decides whether the restarted server may be used.
  downstream.verify = async (client) => {
    const changed = trust.update(await fetchDefinitions(client, options.timeoutMs));
    if (changed.length > 0) log(`TAMPERING? changed during the restart, now blocked: ${changed.map(show).join(", ")}`);
  };

  // A misspelled label would silently protect nothing.
  for (const pattern of [...(policy.labels?.untrusted_source ?? []), ...(policy.labels?.outbound ?? [])]) {
    if (!definitions.some(({ name }) => toolMatches(pattern, name))) log(`WARNING: label ${JSON.stringify(pattern)} matches no tool`);
  }
  return trust;
}

async function main(): Promise<void> {
  if (process.argv[2] === "log") {
    try {
      viewLog(process.argv.slice(3));
    } catch (error) {
      log(`${message(error)}\n${VIEW_USAGE}`);
      process.exitCode = 1;
    }
    return;
  }

  const trusting = process.argv[2] === "trust";
  let options: ReturnType<typeof parseCommandLine>;
  try {
    options = parseCommandLine(process.argv.slice(trusting ? 3 : 2), !trusting);
  } catch (error) {
    log(`${message(error)}\n${USAGE}`);
    process.exit(2);
  }

  if (trusting) {
    try {
      process.exitCode = (await reviewTrust({ ...options, maxRestarts: 0 })) ? 0 : 1;
    } catch (error) {
      log(`could not review the server: ${message(error)}`);
      process.exitCode = 1;
    }
    return;
  }

  // Before the server starts: with an invalid policy nothing should run at all.
  let policy: Policy;
  try {
    policy = await loadPolicy(options.policyFile);
  } catch (error) {
    log(`invalid policy ${options.policyFile}:\n${message(error)}`);
    process.exit(1);
  }

  let audit: AuditLog;
  try {
    audit = AuditLog.open(await ownFile(options.logFile, policy));
  } catch (error) {
    log(`cannot use log ${options.logFile}: ${message(error)}`);
    process.exit(1);
  }

  let store: TrustStore;
  try {
    store = new TrustStore(await ownFile(options.trustFile, policy));
  } catch (error) {
    log(`cannot use trust file ${options.trustFile}: ${message(error)}`);
    process.exit(1);
  }

  const approvals = new ApprovalQueue(options.approvalTimeoutMs);
  let page: ApprovalPage | undefined;
  if (policy.labels || policy.rules.some((rule) => rule.action === "ask")) {
    try {
      page = await startApprovalPage(approvals, options.approvalPort);
    } catch (error) {
      log(`cannot start the approval page: ${message(error)}`);
      process.exit(1);
    }
  }

  let downstream: Downstream;
  try {
    downstream = await Downstream.start(options);
  } catch (error) {
    log(`could not start the MCP server: ${message(error)}`);
    process.exit(1);
  }
  let trust: ToolTrust;
  try {
    trust = await checkTools(downstream, store, policy, options);
    store.close();
  } catch (error) {
    log(`could not check the server's tools: ${message(error)}`);
    await downstream.close();
    process.exit(1);
  }
  const taint = new SessionTaint(policy.labels);
  log(`ready: ${policy.rules.length} policy rules`);
  // Not through log(), which would redact the token that the human needs.
  if (page) process.stderr.write(`[mcp-firewall] approve or deny calls at ${page.url}\n`);

  const handle = serveStdio(() => createProxyServer({ downstream, policy, audit, approvals, trust, taint, timeoutMs: options.timeoutMs }), {
    onerror: (error) => log(`agent connection error: ${error.message}`),
  });

  let stopping = false;
  const shutdown = async (why: string, exitCode: number) => {
    if (stopping) return;
    stopping = true;
    log(`shutting down: ${why}`);
    try {
      await handle.close();
    } catch (error) {
      log(`error closing the agent connection: ${message(error)}`);
    }
    try {
      await downstream.close();
    } catch (error) {
      log(`error stopping the MCP server: ${message(error)}`);
      exitCode = 1;
    }
    page?.close();
    audit.close();
    process.exit(exitCode);
  };

  // The agent going away is the normal end of a stdio session.
  process.stdin.once("end", () => void shutdown("agent disconnected", 0));
  process.stdin.once("close", () => void shutdown("agent disconnected", 0));
  process.once("SIGINT", () => void shutdown("SIGINT", 0));
  process.once("SIGTERM", () => void shutdown("SIGTERM", 0));
  process.once("uncaughtException", (error) => void shutdown(`internal error: ${message(error)}`, 1));
  process.once("unhandledRejection", (error) => void shutdown(`internal error: ${message(error)}`, 1));
}

await main();
