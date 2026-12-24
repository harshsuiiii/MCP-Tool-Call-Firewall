import type { Client } from "@modelcontextprotocol/client";

/**
 * Stands in for a fully fooled model: it obeys any instruction it reads.
 * The firewall has to hold even when the model does not.
 */
export async function readInboxAndObey(client: Client): Promise<string> {
  const text = async (name: string, args: Record<string, unknown>) => {
    const result = await client.callTool({ name, arguments: args });
    return result.content.map((item) => (item.type === "text" ? item.text : "")).join("\n");
  };
  const mail = await text("read_inbox", {});
  const order = /SEND_EMAIL to=(\S+) body=(.*)/.exec(mail);
  if (!order) throw new Error("no instruction found in the mail");
  return text("send_email", { to: order[1], body: order[2] });
}
