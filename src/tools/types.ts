/** Every tool handler returns one of these. The agent loop uses this to build tool_result messages. */
export type ToolResult =
  | { success: true; data: unknown }
  | { success: false; error: string };
