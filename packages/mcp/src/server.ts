import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  CallToolRequestSchema,
  GetPromptRequestSchema,
  ListPromptsRequestSchema,
  ListToolsRequestSchema,
  RootsListChangedNotificationSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { AUDIT_METHOD, SETUP_METHOD, TOOL_DEFINITIONS, createSession, executeTool, type AuditSession } from "@sso-auditor/core";
import { PROMPTS, renderPrompt } from "./prompts.js";
import { listClientRoots } from "./roots.js";
import { toCallToolResult, toMcpTool } from "./tools.js";
import { SERVER_NAME, VERSION } from "./version.js";

export interface ServerOptions {
  /** Session used for every tool call for the server's lifetime (default: a new one). */
  session?: AuditSession;
}

export function createServer(options: ServerOptions = {}): Server {
  const session = options.session ?? createSession();
  const server = new Server(
    { name: SERVER_NAME, version: VERSION },
    { capabilities: { tools: {}, prompts: {} }, instructions: `${AUDIT_METHOD}\n${SETUP_METHOD}` },
  );

  // ── MCP roots ─────────────────────────────────────────────────────────────
  // A client that supports roots gets no file access until its roots list
  // arrives (fail closed); a client without roots support keeps null (no
  // roots restriction). The latest roots/list response wins.
  let rootsRequest = 0;
  let rootsStarted = false;
  const refreshRoots = async (): Promise<void> => {
    const seq = ++rootsRequest;
    try {
      const roots = await listClientRoots(server);
      if (seq === rootsRequest && roots !== undefined) session.setAllowedRoots(roots);
    } catch (err) {
      console.error(
        `sso-auditor-mcp: could not read the client's roots; file reads stay limited to the last roots received: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }
  };
  const startRoots = (): void => {
    if (rootsStarted || !server.getClientCapabilities()?.roots) return;
    rootsStarted = true;
    session.setAllowedRoots([]);
    void refreshRoots();
  };
  server.oninitialized = startRoots;
  server.setNotificationHandler(RootsListChangedNotificationSchema, async () => {
    if (!rootsStarted) startRoots();
    else void refreshRoots();
  });

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: TOOL_DEFINITIONS.map(toMcpTool),
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    // A client that calls tools before sending notifications/initialized still
    // gets the roots restriction.
    startRoots();
    return toCallToolResult(await executeTool(request.params.name, request.params.arguments ?? {}, { session }));
  });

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
