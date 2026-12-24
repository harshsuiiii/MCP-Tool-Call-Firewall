import { toolMatches } from "../policy/evaluate.js";
import type { Policy } from "../policy/schema.js";

/**
 * Remembers whether this session has read untrusted content. Once it has, the
 * agent may be acting on injected instructions, and nothing can prove that it
 * is not. So this never resets while the firewall runs.
 */
export class SessionTaint {
  #source: string | undefined;

  constructor(private readonly labels: Policy["labels"]) {}

  /** Call before forwarding, so the mark is in place before the agent sees any content. */
  beforeForward(tool: string): void {
    if (this.labels?.untrusted_source.some((pattern) => toolMatches(pattern, tool))) this.#source ??= tool;
  }

  /** Why this call needs a human, or undefined if it does not. */
  whyAsk(tool: string): string | undefined {
    if (this.#source === undefined || !this.labels?.outbound.some((pattern) => toolMatches(pattern, tool))) return undefined;
    return `this session has read untrusted content (through ${JSON.stringify(this.#source)}), so outbound actions need human approval`;
  }
}
