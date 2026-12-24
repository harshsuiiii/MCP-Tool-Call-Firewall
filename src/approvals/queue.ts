import { randomUUID } from "node:crypto";
import { canonicalHash } from "../hash.js";
import { printable } from "../log.js";

export type ApprovalOutcome = "approved" | "denied" | "timeout" | "cancelled";

/** What the human sees. All text is made safe to display, and nothing is left out. */
export interface PendingApproval {
  id: string;
  hash: string;
  tool: string;
  args: string;
  rule: string;
  reason: string;
  expiresAt: number;
}

/** The call could not be put to a human. The message is safe to show to the agent. */
export class ApprovalUnavailable extends Error {}

interface Entry {
  view: PendingApproval;
  approved: boolean;
  settle: (outcome: ApprovalOutcome) => void;
}

/** More than this at once is not a queue a person can review with care. */
const MAX_PENDING = 20;
/** Longer arguments are refused rather than shown in part. */
const MAX_SHOWN = 50_000;

/** Identifies a call by its tool and exact arguments. Property order does not matter. */
export function callHash(tool: string, args: unknown): string {
  return canonicalHash([tool, args ?? null]);
}

export class ApprovalQueue {
  readonly #entries = new Map<string, Entry>();

  constructor(private readonly timeoutMs: number) {}

  /**
   * Waits for a human. "approved" is only a promise to run this exact call:
   * the caller must still redeem it with `consume`. Throws if it cannot be asked.
   */
  async request(
    call: { tool: string; args: unknown; rule: string; reason: string },
    signal: AbortSignal,
  ): Promise<{ id: string; outcome: ApprovalOutcome }> {
    const id = randomUUID();
    if (signal.aborted) return { id, outcome: "cancelled" };
    if (this.#entries.size >= MAX_PENDING) throw new ApprovalUnavailable("too many calls are already waiting for approval");
    const args = JSON.stringify(call.args ?? {}, null, 2).split("\n").map(printable).join("\n");
    if (args.length + call.tool.length > MAX_SHOWN) throw new ApprovalUnavailable("the call is too large for a human to review");

    const outcome = await new Promise<ApprovalOutcome>((resolve) => {
      const settle = (result: ApprovalOutcome) => {
        clearTimeout(timer);
        signal.removeEventListener("abort", cancel);
        if (result !== "approved") this.#entries.delete(id);
        resolve(result);
      };
      const cancel = () => settle("cancelled");
      const timer = setTimeout(() => settle("timeout"), this.timeoutMs);
      signal.addEventListener("abort", cancel);
      this.#entries.set(id, {
        view: {
          id,
          hash: callHash(call.tool, call.args),
          tool: printable(call.tool),
          args,
          rule: call.rule,
          reason: printable(call.reason),
          expiresAt: Date.now() + this.timeoutMs,
        },
        approved: false,
        settle,
      });
    });
    return { id, outcome };
  }

  pending(): PendingApproval[] {
    return [...this.#entries.values()].filter((entry) => !entry.approved).map((entry) => entry.view);
  }

  /** Records the human's choice. False if there is no such call waiting, or it is not the one they saw. */
  decide(id: string, hash: string, approve: boolean): boolean {
    const entry = this.#entries.get(id);
    if (!entry || entry.approved || entry.view.hash !== hash || Date.now() >= entry.view.expiresAt) return false;
    entry.approved = approve;
    entry.settle(approve ? "approved" : "denied");
    return true;
  }

  /** Uses up an approval. True once at most, and only for exactly the call that was approved. */
  consume(id: string, tool: string, args: unknown): boolean {
    const entry = this.#entries.get(id);
    this.discard(id);
    return entry !== undefined && entry.approved && entry.view.hash === callHash(tool, args);
  }

  /** Forgets a call, including an approval that was given but not used. */
  discard(id: string): void {
    this.#entries.delete(id);
  }
}
