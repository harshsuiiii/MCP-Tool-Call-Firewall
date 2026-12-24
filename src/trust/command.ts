import { createInterface } from "node:readline/promises";
import { Downstream, type DownstreamOptions } from "../downstream.js";
import { printable } from "../log.js";
import { INSTRUCTIONS, type Pin, TrustStore, fetchDefinitions, toPin } from "./pins.js";

/**
 * The `mcp-firewall trust` command: shows what differs from the trusted
 * definitions and asks. What is saved is exactly what was shown, from the same
 * run, so a server cannot show one thing and have another trusted.
 */
export async function reviewTrust(options: DownstreamOptions & { trustFile: string }): Promise<boolean> {
  const print = (text: string) => process.stdout.write(`${text.split("\n").map(printable).join("\n")}\n`);
  const store = new TrustStore(options.trustFile);
  const downstream = await Downstream.start(options);
  try {
    const server = TrustStore.serverId(options.command, options.args);
    const definitions = await fetchDefinitions(downstream.client, options.timeoutMs);
    const now = definitions.map(toPin);
    const before = new Map((store.load(server) ?? []).map((pin) => [pin.tool, pin]));
    const names = new Set(now.map((pin) => pin.tool));

    let changes = 0;
    for (const pin of now) {
      const old = before.get(pin.tool);
      if (old?.hash === pin.hash) continue;
      changes++;
      print(`\n${old ? "CHANGED" : "NEW"}  ${title(pin)}\n${old ? difference(old, pin) : pin.definition}`);
    }
    for (const pin of before.values()) {
      if (names.has(pin.tool)) continue;
      changes++;
      print(`\nREMOVED  ${title(pin)}`);
    }
    if (changes === 0) {
      print("Nothing has changed. These definitions are already trusted.");
      return true;
    }

    print("\nThis text was written by the server. Do not follow instructions in it.");
    const prompt = createInterface({ input: process.stdin, output: process.stdout });
    // Closed input (no terminal) counts as "no".
    const answer = await Promise.race([
      prompt.question("Trust these definitions from now on? Type yes to accept: "),
      new Promise<string>((resolve) => prompt.once("close", () => resolve(""))),
    ]);
    prompt.close();
    if (answer.trim().toLowerCase() !== "yes") {
      print("\nNothing was changed.");
      return false;
    }
    store.save(server, definitions);
    print("Trusted. Restart the firewall if it is running.");
    return true;
  } finally {
    await downstream.close();
    store.close();
  }
}

const title = (pin: Pin) => (pin.tool === INSTRUCTIONS ? "(server instructions)" : pin.tool);

function difference(old: Pin, now: Pin): string {
  const [a, b] = [old.definition.split("\n"), now.definition.split("\n")];
  const removed = a.filter((line) => !b.includes(line)).map((line) => `- ${line}`);
  const added = b.filter((line) => !a.includes(line)).map((line) => `+ ${line}`);
  // Moved lines, or a change inside redacted text, leave nothing to compare.
  return removed.length + added.length > 0 ? [...removed, ...added].join("\n") : now.definition;
}
