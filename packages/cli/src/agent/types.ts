import type Anthropic from "@anthropic-ai/sdk";
import type { DiagnosisReport } from "@sso-auditor/core";

// ── Input ─────────────────────────────────────────────────────────────────────

// Prepared locally by prepareInputs (see inputs.ts): raw content stays in the
// session's store; only ids and masked summaries reach the model.
export type { PreparedInput as AgentInput } from "./inputs.js";

// ── Tool call tracking ────────────────────────────────────────────────────────

export interface ToolCall {
  name: string;
  input: Record<string, unknown>;
  result: unknown;
  error?: string;
}

// ── Agent state ───────────────────────────────────────────────────────────────

export interface AgentState {
  messages: Anthropic.Beta.BetaMessageParam[];
  toolCalls: ToolCall[];
  iterations: number;
  report: DiagnosisReport | null;
}
