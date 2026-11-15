import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  CallToolRequestSchema,
  GetPromptRequestSchema,
  ListPromptsRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { AUDIT_METHOD, TOOL_DEFINITIONS, executeTool } from "@sso-auditor/core";
import { PROMPTS, renderPrompt } from "./prompts.js";
import { toCallToolResult, toMcpTool } from "./tools.js";
import { SERVER_NAME, VERSION } from "./version.js";

export function createServer(): Server {
  const server = new Server(
    { name: SERVER_NAME, version: VERSION },
    { capabilities: { tools: {}, prompts: {} }, instructions: AUDIT_METHOD },
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: TOOL_DEFINITIONS.map(toMcpTool),
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request) =>
    toCallToolResult(await executeTool(request.params.name, request.params.arguments ?? {})),
  );

  server.setRequestHandler(ListPromptsRequestSchema, async () => ({
    prompts: PROMPTS.map((p) => ({
      name: p.name,
      title: p.title,
      description: p.description,
      arguments: p.arguments,
    })),
  }));

  server.setRequestHandler(GetPromptRequestSchema, async (request) =>
    renderPrompt(request.params.name, request.params.arguments),
  );

  return server;
}
