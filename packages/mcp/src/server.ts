import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { AUDIT_METHOD, TOOL_DEFINITIONS, executeTool } from "@sso-auditor/core";
import { toCallToolResult, toMcpTool } from "./tools.js";
import { SERVER_NAME, VERSION } from "./version.js";

export function createServer(): Server {
  const server = new Server(
    { name: SERVER_NAME, version: VERSION },
    { capabilities: { tools: {} }, instructions: AUDIT_METHOD },
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: TOOL_DEFINITIONS.map(toMcpTool),
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request) =>
    toCallToolResult(await executeTool(request.params.name, request.params.arguments ?? {})),
  );

  return server;
}
