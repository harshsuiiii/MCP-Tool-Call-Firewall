import { createInterface } from "node:readline";
import type { Readable } from "node:stream";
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
}

/** The real MCP server, running as our subprocess. */
export class Downstream {
  #alive = true;
  #closing = false;

  private constructor(readonly client: Client) {}

  /** Starts the server and completes the handshake, or throws leaving no process behind. */
  static async start(options: DownstreamOptions): Promise<Downstream> {
    // No client capabilities are declared, so the server cannot ask the agent
    // for sampling, elicitation or roots through us.
    const client = new Client({ name: "mcp-firewall", version: "0.1.0" });
    const transport = new StdioClientTransport({
      command: options.command,
      args: options.args,
      env: options.env ?? {},
      stderr: "pipe",
    });
    // Relayed through log() so that secrets the server prints are redacted too.
    const stderr = transport.stderr as Readable; // always set when stderr is "pipe"
    createInterface({ input: stderr }).on("line", (line) => log(`server: ${line}`));
    const downstream = new Downstream(client);
    client.onerror = (error) => log(`downstream error: ${error.message}`);
    client.onclose = () => {
      downstream.#alive = false;
      if (!downstream.#closing) log("downstream server exited; all further calls will be refused");
    };
    try {
      await client.connect(transport, { timeout: options.timeoutMs });
    } catch (error) {
      await downstream.close();
      await transport.close();
      throw error;
    }
    return downstream;
  }

  get alive(): boolean {
    return this.#alive;
  }

  /** Ends the subprocess: closes its stdin, then SIGTERM, then SIGKILL (done by the SDK). */
  async close(): Promise<void> {
    this.#closing = true;
    await this.client.close();
  }
}
