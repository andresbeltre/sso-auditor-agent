import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { TOOL_NAMES } from "@sso-auditor/core";

const binPath = fileURLToPath(new URL("../dist/stdio.js", import.meta.url));

let client: Client;

beforeAll(async () => {
  if (!existsSync(binPath)) {
    throw new Error("packages/mcp/dist/stdio.js is missing: run `npm run build` first");
  }
  client = new Client({ name: "e2e-client", version: "0.0.0" });
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [binPath],
    stderr: "pipe",
  });
  await client.connect(transport);
}, 20_000);

afterAll(async () => {
  await client?.close();
});

describe("stdio bin", () => {
  it("lists all core tools over stdio", async () => {
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name)).toEqual([...TOOL_NAMES]);
  }, 20_000);

  it("calls lookup_error_code with AADSTS50105 over stdio", async () => {
    const result = await client.callTool({
      name: "lookup_error_code",
      arguments: { code: "AADSTS50105" },
    });
    expect(result.isError).toBeFalsy();
    const content = result.content as Array<{ type: string; text?: string }>;
    expect(content[0]?.text).toContain("AADSTS50105");
  }, 20_000);
});
