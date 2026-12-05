/** Every tool handler returns one of these. */
export type ToolResult =
  | { success: true; data: unknown }
  | { success: false; error: string };

/** Provider-neutral tool definition (JSON Schema input). Adapters map this to a provider's tool format. */
export interface ToolDefinition {
  name: string;
  description: string;
  input_schema: {
    type: "object";
    properties?: Record<string, unknown>;
    required?: string[];
  };
}
