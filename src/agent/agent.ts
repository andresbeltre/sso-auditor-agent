import Anthropic from "@anthropic-ai/sdk";
import { detectInputType } from "../parsers/detect.js";
import { TOOL_DEFINITIONS, executeTool } from "../tools/registry.js";
import { SYSTEM_PROMPT } from "./system-prompt.js";
import type { AgentInput, AgentState, DiagnosisReport, ToolCall } from "./types.js";

const MAX_ITERATIONS = Number(process.env["AGENT_MAX_ITERATIONS"] ?? 10);
const MODEL = process.env["ANTHROPIC_MODEL"] ?? "claude-sonnet-4-6";

// ── Callbacks for live CLI progress ──────────────────────────────────────────

export interface AgentCallbacks {
  onToolCall?: (name: string) => void;
  onToolResult?: (name: string, success: boolean) => void;
  onIteration?: (n: number) => void;
  onThinking?: (text: string) => void;
}

// ── Input builder ─────────────────────────────────────────────────────────────

function buildUserMessage(input: AgentInput): string {
  const TYPE_LABELS: Record<string, string> = {
    saml_assertion_b64: "Base64-encoded SAML assertion/response (HTTP-POST binding)",
    saml_response_xml:  "SAML Response or Assertion XML",
    idp_metadata_xml:   "IdP SAML Metadata XML",
    sp_metadata_xml:    "SP SAML Metadata XML",
    jwt_token:          "JWT token (OIDC access or ID token)",
    error_code:         "SSO error code",
    unknown:            "Unknown SSO artifact",
  };

  const lines: string[] = [
    "Please audit the following SSO artifact:",
    "",
    `Type detected: ${TYPE_LABELS[input.type] ?? input.type}`,
    "---BEGIN ARTIFACT---",
    input.raw,
    "---END ARTIFACT---",
  ];

  const s = input.supplementary;
  if (s) {
    if (s.idpMetadata) {
      lines.push("", "IdP Metadata XML:", "---BEGIN IDP METADATA---", s.idpMetadata, "---END IDP METADATA---");
    }
    if (s.spMetadata) {
      lines.push("", "SP Metadata XML:", "---BEGIN SP METADATA---", s.spMetadata, "---END SP METADATA---");
    }
    if (s.expectedIssuer)   lines.push("", `Expected OIDC Issuer: ${s.expectedIssuer}`);
    if (s.expectedAudience) lines.push("", `Expected OIDC Audience: ${s.expectedAudience}`);
  }

  return lines.join("\n");
}

// ── Main agent loop ───────────────────────────────────────────────────────────

export async function runAgent(
  input: AgentInput,
  callbacks: AgentCallbacks = {}
): Promise<AgentState> {
  // Auto-detect type if not set
  if (input.type === "unknown") {
    input.type = detectInputType(input.raw);
  }

  const client = new Anthropic();

  const state: AgentState = {
    messages: [{ role: "user", content: buildUserMessage(input) }],
    toolCalls: [],
    iterations: 0,
    report: null,
  };

  while (state.iterations < MAX_ITERATIONS) {
    state.iterations++;
    callbacks.onIteration?.(state.iterations);

    // ── Call Claude ────────────────────────────────────────────────────────
    const response = await client.messages.create({
      model: MODEL,
      max_tokens: 4096,
      system: SYSTEM_PROMPT,
      tools: TOOL_DEFINITIONS,
      messages: state.messages,
    });

    // Emit any thinking text
    for (const block of response.content) {
      if (block.type === "text" && block.text.trim()) {
        callbacks.onThinking?.(block.text.trim());
      }
    }

    // Add assistant turn to history
    state.messages.push({ role: "assistant", content: response.content });

    // Extract tool_use blocks from this response
    const toolUseBlocks = response.content.filter(
      (b): b is Anthropic.ToolUseBlock => b.type === "tool_use"
    );

    // No tools called → agent finished its reasoning
    if (toolUseBlocks.length === 0) break;

    // ── Execute all tools in parallel ──────────────────────────────────────
    const executions = await Promise.all(
      toolUseBlocks.map(async (block) => {
        callbacks.onToolCall?.(block.name);

        const result = await executeTool(
          block.name,
          block.input as Record<string, unknown>
        );

        callbacks.onToolResult?.(block.name, result.success);

        // Record in state
        const tc: ToolCall = {
          name: block.name,
          input: block.input as Record<string, unknown>,
          result: result.success ? result.data : null,
          ...(result.success ? {} : { error: result.error }),
        };
        state.toolCalls.push(tc);

        // Capture report when generate_diagnosis_report is called
        if (block.name === "generate_diagnosis_report" && result.success) {
          const report = result.data as DiagnosisReport;
          report.toolCallsUsed = state.toolCalls.map((c) => c.name);
          state.report = report;
        }

        return { block, result };
      })
    );

    // ── Return tool results to Claude ──────────────────────────────────────
    state.messages.push({
      role: "user",
      content: executions.map(({ block, result }) => ({
        type: "tool_result" as const,
        tool_use_id: block.id,
        content: result.success
          ? JSON.stringify(result.data, null, 2)
          : `ERROR: ${result.error}`,
        is_error: !result.success,
      })),
    });

    // Stop as soon as the report is generated
    if (state.report !== null) break;
  }

  // ── Fallback if agent never called generate_diagnosis_report ─────────────
  if (!state.report) {
    state.report = {
      summary:
        "The agent completed analysis but did not generate a structured report. " +
        "Review the tool call log for findings.",
      protocol: "unknown",
      issues: [],
      toolCallsUsed: state.toolCalls.map((c) => c.name),
      rawFindings: {},
    };
  }

  return state;
}
