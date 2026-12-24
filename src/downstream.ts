import { createInterface } from "node:readline";
import type { Readable } from "node:stream";
import { setTimeout as sleep } from "node:timers/promises";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { log } from "./log.js";

export interface DownstreamOptions {
  command: string;
  args: string[];
  /** Added to the SDK's short list of safe variables. Nothing else is passed on. */
  env?: Record<string, string>;
  /** Applies to the startup handshake and to every forwarded request. */
  timeoutMs: number;
  /** How often a crashed server is started again within RESTART_WINDOW_MS. Default: never. */
  maxRestarts?: number;
}

const RESTART_WINDOW_MS = 10 * 60_000;
/** Doubles with every recent restart. */
const FIRST_DELAY_MS = 500;

/** The real MCP server, running as our subprocess. Started again if it crashes. */
export class Downstream {
  /** Must approve a restarted server before it gets any call. Refuses until it is set. */
  verify: (client: Client) => Promise<void> = async () => {
    throw new Error("its tools cannot be checked yet");
  };
  /** Called when the tool list may have changed: on the server's word, and after a restart. */
  onToolsChanged: (() => void) | undefined;

  #client!: Client; // set by start() before anyone else sees the object
  #alive = false;
  #starting: { client: Client; transport: StdioClientTransport } | undefined;
  /** Restarted, but not verified yet. */
  #candidate: Client | undefined;
  #restarting: Promise<void> | undefined;
  #restarts: number[] = [];
  readonly #dead = new WeakSet<Client>();
  readonly #closing = new AbortController();

  private constructor(private readonly options: DownstreamOptions) {}

  /** Starts the server and completes the handshake, or throws leaving no process behind. */
  static async start(options: DownstreamOptions): Promise<Downstream> {
    const downstream = new Downstream(options);
    downstream.#client = await downstream.#connect();
    downstream.#alive = true;
    return downstream;
  }

  /** The running server. After a restart this is a different client, already verified. */
  get client(): Client {
    return this.#client;
  }

  get alive(): boolean {
    return this.#alive;
  }

  /** Waits for a restart in progress, for at most one timeout. Check `alive` afterwards. */
  async ready(): Promise<void> {
    if (this.#restarting) await Promise.race([this.#restarting, sleep(this.options.timeoutMs, undefined, { ref: false })]);
  }

  /** Ends the subprocess: closes its stdin, then SIGTERM, then SIGKILL (done by the SDK). */
  async close(): Promise<void> {
    this.#closing.abort();
    this.#alive = false;
    await this.#stop(this.#starting);
    await this.#candidate?.close();
    await this.#client?.close();
    await this.#restarting;
  }

  async #connect(): Promise<Client> {
    // No client capabilities are declared, so the server cannot ask the agent
    // for sampling, elicitation or roots through us.
    const client = new Client({ name: "mcp-firewall", version: "0.1.0" });
    const { command, args, env = {}, timeoutMs } = this.options;
    const transport = new StdioClientTransport({ command, args, env, stderr: "pipe" });
    // Relayed through log() so that secrets the server prints are redacted too.
    const stderr = transport.stderr as Readable; // always set when stderr is "pipe"
    createInterface({ input: stderr }).on("line", (line) => log(`server: ${line}`));
    client.onerror = (error) => log(`downstream error: ${error.message}`);
    client.onclose = () => this.#closed(client);
    client.setNotificationHandler("notifications/tools/list_changed", () => {
      // While a new server is being verified, #restart reports the change itself.
      if (client === this.#client) this.onToolsChanged?.();
    });
    const starting = { client, transport };
    this.#starting = starting;
    try {
      await client.connect(transport, { timeout: timeoutMs });
      return client;
    } catch (error) {
      await this.#stop(starting);
      throw error;
    } finally {
      this.#starting = undefined;
    }
  }

  async #stop(server: { client: Client; transport: StdioClientTransport } | undefined): Promise<void> {
    await server?.client.close();
    await server?.transport.close(); // the client does not own it until connected
  }

  #closed(client: Client): void {
    this.#dead.add(client);
    if (client !== this.#client || !this.#alive) return; // it never got into use, or we are closing
    this.#alive = false;
    this.#restarting = this.#restart().finally(() => (this.#restarting = undefined));
  }

  async #restart(): Promise<void> {
    const { maxRestarts = 0 } = this.options;
    const { signal } = this.#closing;
    while (!signal.aborted) {
      const now = Date.now();
      this.#restarts = this.#restarts.filter((time) => now - time < RESTART_WINDOW_MS);
      if (this.#restarts.length >= maxRestarts) {
        log(`the MCP server is not running and will not be started again (${maxRestarts} restarts allowed); refusing all further calls`);
        return;
      }
      const delay = FIRST_DELAY_MS * 2 ** this.#restarts.length;
      this.#restarts.push(now);
      log(`the MCP server is not running; restart ${this.#restarts.length} of ${maxRestarts} in ${delay} ms`);
      let client: Client | undefined;
      try {
        await sleep(delay, undefined, { signal });
        client = this.#candidate = await this.#connect();
        await this.verify(client);
        if (signal.aborted || this.#dead.has(client)) throw new Error("it exited again");
        // Only now can calls reach it, with nothing awaited since it was verified.
        this.#client = client;
        this.#alive = true;
        log("the MCP server is running again");
        this.onToolsChanged?.();
        return;
      } catch (error) {
        await client?.close();
        if (!signal.aborted) log(`restart failed: ${error instanceof Error ? error.message : String(error)}`);
      } finally {
        this.#candidate = undefined;
      }
    }
  }
}
