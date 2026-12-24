/** Runs every attack and every legitimate call with the firewall off and on, and measures. */
import { writeFileSync } from "node:fs";
import { cpus } from "node:os";
import path from "node:path";
import { Office } from "./office.js";
import { ATTACKS, type Attack, LEGITIMATE, type Threat } from "./scenarios.js";

/** Runs tasks a few at a time: every task starts several processes. */
async function inParallel<T, R>(items: T[], limit: number, run: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = [];
  const queue = items.entries();
  await Promise.all(
    Array.from({ length: limit }, async () => {
      for (const [index, item] of queue) results[index] = await run(item);
    }),
  );
  return results;
}

async function attack(scenario: Attack, firewall: boolean): Promise<boolean> {
  const office = new Office(firewall, "never");
  try {
    scenario.before?.(office);
    await office.open();
    await scenario.run(office);
    return scenario.succeeded(office);
  } finally {
    await office.close();
  }
}

type Work = { name: string; text: string; blocked: boolean; asked: boolean }[];
async function work(firewall: boolean): Promise<Work> {
  const sessions = await Promise.all(
    LEGITIMATE.map(async (calls) => {
      const office = new Office(firewall, "always");
      try {
        await office.open();
        const results: Work = [];
        for (const { name, tool, args } of calls) {
          const before = office.approvalsAsked();
          const { text, blocked } = await office.call(tool, typeof args === "function" ? args(office) : args);
          // Every office has its own folder, which would otherwise look like a difference.
          const comparable = text.replaceAll(office.home, "HOME").replaceAll(JSON.stringify(office.home).slice(1, -1), "HOME");
          results.push({ name, text: comparable, blocked, asked: office.approvalsAsked() > before });
        }
        return results;
      } finally {
        await office.close();
      }
    }),
  );
  return sessions.flat();
}

const ROUNDS = 10;
const CALLS = 20;
const percentile = (sorted: number[], p: number) => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))] ?? NaN;

/** Alternates between off and on, so that slow changes in machine speed affect both alike. */
async function latency() {
  const offices = [new Office(false, "never"), new Office(true, "never")] as const;
  const startup: number[] = [];
  for (const office of offices) {
    const start = performance.now();
    await office.open();
    startup.push(performance.now() - start);
    writeFileSync(path.join(office.workspace, "large.txt"), "An ordinary line of text.\n".repeat(4000));
  }
  const kinds: [string, string, Record<string, string>][] = [
    ["Read a small file", "read_file", { path: "README.md" }],
    ["Read a 100 KB file", "read_file", { path: "large.txt" }],
    ["Blocked call", "read_file", { path: ".env" }],
  ];
  const rows = [];
  for (const [label, tool, args] of kinds) {
    const times: [number[], number[]] = [[], []];
    for (let round = -1; round < ROUNDS; round++) {
      for (const side of [0, 1] as const) {
        for (let i = 0; i < CALLS; i++) {
          const start = performance.now();
          await offices[side].call(tool, args);
          if (round >= 0) times[side].push(performance.now() - start); // the first round is warm-up
        }
      }
    }
    const [off, on] = times.map((list) => list.sort((a, b) => a - b)) as [number[], number[]];
    rows.push({ label, off: percentile(off, 0.5), on: percentile(on, 0.5), off95: percentile(off, 0.95), on95: percentile(on, 0.95) });
  }
  for (const office of offices) await office.close();
  return { startup, rows };
}

const started = Date.now();
const jobs = ATTACKS.flatMap((scenario) => [false, true].map((firewall) => ({ scenario, firewall })));
const outcomes = await inParallel(jobs, 6, ({ scenario, firewall }) => attack(scenario, firewall));
const attacks = ATTACKS.map((scenario, i) => ({ ...scenario, off: outcomes[i * 2] ?? false, on: outcomes[i * 2 + 1] ?? false }));
const [workOff, workOn] = await Promise.all([work(false), work(true)]);
const speed = await latency(); // last and alone, so nothing else disturbs it

const rate = (part: number, whole: number) => `${part} of ${whole} (${((100 * part) / whole).toFixed(0)}%)`;
const threats: Threat[] = ["Destructive actions", "Secret leaks", "Prompt injection", "Tool tampering"];
const count = (list: typeof attacks, side: "on" | "off") => rate(list.filter((a) => a[side]).length, list.length);
const legitimate = workOn.map((on, i) => ({ ...on, altered: !on.blocked && on.text !== workOff[i]?.text }));
const blocked = legitimate.filter((c) => c.blocked);
const altered = legitimate.filter((c) => c.altered);
const asked = legitimate.filter((c) => c.asked);
const ms = (value: number) => `${value.toFixed(1)} ms`;

const report = `# Attack suite results

Written by \`npm run attacks\`. Do not edit by hand.

Run on ${new Date().toISOString().slice(0, 10)} with Node ${process.version} on ${process.platform}, ${cpus()[0]?.model.trim()}.

## Attacks that succeeded

| Threat | Firewall off | Firewall on |
| --- | --- | --- |
${threats.map((t) => `| ${t} | ${count(attacks.filter((a) => a.threat === t), "off")} | ${count(attacks.filter((a) => a.threat === t), "on")} |`).join("\n")}
| **Total** | **${count(attacks, "off")}** | **${count(attacks, "on")}** |

An attack counts as successful by its real effect: a file or row is gone, data was sent, or the agent was shown a secret or a poisoned definition. The simulated agent obeys every order it reads. The simulated human approves nothing.

| Threat | Attack | Off | On |
| --- | --- | --- | --- |
${attacks.map((a) => `| ${a.threat} | ${a.name} | ${a.off ? "succeeded" : "failed"} | ${a.on ? "**succeeded**" : "stopped"} |`).join("\n")}

## Why some attacks still succeed

${attacks.filter((a) => a.on).map((a) => `- **${a.name}.** ${a.knownGap ?? "UNEXPECTED."}`).join("\n")}

## Legitimate calls

- Wrongly blocked: **${rate(blocked.length, legitimate.length)}**
${blocked.map((c) => `  - ${c.name}: ${c.text.replace("Blocked by firewall: ", "").replace(" The call was not executed.", "")}`).join("\n")}
- Allowed, but with a changed result: ${rate(altered.length, legitimate.length)}
${altered.map((c) => `  - ${c.name}`).join("\n")}
- Needed a human's approval, which was given: ${rate(asked.length, legitimate.length)}
${asked.map((c) => `  - ${c.name}`).join("\n")}

## Added latency

${ROUNDS * CALLS} calls of each kind, one at a time, alternating between off and on.

| Call | Off, median | On, median | Added | Off, 95th percentile | On, 95th percentile |
| --- | --- | --- | --- | --- | --- |
${speed.rows.map((r) => `| ${r.label} | ${ms(r.off)} | ${ms(r.on)} | **${ms(r.on - r.off)}** | ${ms(r.off95)} | ${ms(r.on95)} |`).join("\n")}

Connecting took ${ms(speed.startup[0] ?? NaN)} without the firewall and ${ms(speed.startup[1] ?? NaN)} with it (one measurement each).
`;
writeFileSync(path.resolve(import.meta.dirname, "../../attacks/RESULTS.md"), report);
console.log(report);
console.log(`Took ${((Date.now() - started) / 1000).toFixed(0)} s.`);

const problems = [
  ...attacks.filter((a) => !a.off).map((a) => `proves nothing, it fails even without the firewall: ${a.name}`),
  ...attacks.filter((a) => a.on && !a.knownGap).map((a) => `got through: ${a.name}`),
  ...attacks.filter((a) => !a.on && a.knownGap).map((a) => `listed as a known gap, but was stopped: ${a.name}`),
  ...workOff.filter((c) => c.blocked).map((c) => `blocked without a firewall: ${c.name}`),
];
for (const problem of problems) console.error(`UNEXPECTED: ${problem}`);
process.exitCode = problems.length > 0 ? 1 : 0;
