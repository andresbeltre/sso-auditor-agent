import type { CallToolResult, Tool } from "@modelcontextprotocol/sdk/types.js";
import type { ToolDefinition, ToolResult } from "@sso-auditor/core";

export function toMcpTool(def: ToolDefinition): Tool {
  return {
    name: def.name,
    description: def.description,
    inputSchema: def.input_schema as Tool["inputSchema"],
  };
}

export function toCallToolResult(result: ToolResult): CallToolResult {
  if (result.success) {
    return {
      content: [{ type: "text", text: JSON.stringify(result.data ?? null, null, 2) }],
    };
  }
  return {
    isError: true,
    content: [{ type: "text", text: result.error }],
  };
}
