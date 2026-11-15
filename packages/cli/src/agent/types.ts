import type Anthropic from "@anthropic-ai/sdk";
import type { InputType, DiagnosisReport } from "@sso-auditor/core";

// ── Input ─────────────────────────────────────────────────────────────────────

export interface AgentInput {
  raw: string;
  type: InputType;
  // Optional supplementary inputs (user can provide multiple)
  supplementary?: {
    idpMetadata?: string;
    spMetadata?: string;
    expectedIssuer?: string;
    expectedAudience?: string;
  };
}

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
