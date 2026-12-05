import type Anthropic from "@anthropic-ai/sdk";
import type { ToolDefinition } from "@sso-auditor/core";

/** Adapt provider-neutral tool definitions to Anthropic's beta tool shape. */
export function toAnthropicTools(defs: ToolDefinition[]): Anthropic.Beta.BetaTool[] {
  return defs.map((d) => ({ ...d, eager_input_streaming: true }));
}
