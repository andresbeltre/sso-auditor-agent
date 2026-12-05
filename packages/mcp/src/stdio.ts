#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createServer } from "./server.js";

async function main(): Promise<void> {
  const server = createServer();
  await server.connect(new StdioServerTransport());
}

main().catch((err: unknown) => {
  console.error(`sso-auditor-mcp: fatal error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
