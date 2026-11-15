import Anthropic from "@anthropic-ai/sdk";
import { detectInputType, TOOL_DEFINITIONS, executeTool, AUDIT_METHOD } from "@sso-auditor/core";
import type { DiagnosisReport } from "@sso-auditor/core";
import { contentForResend } from "./fallback.js";
import { toAnthropicTools } from "./tools.js";
import type { AgentInput, AgentState, ToolCall } from "./types.js";

const MAX_ITERATIONS = Number(process.env["AGENT_MAX_ITERATIONS"] ?? 10);
const MODEL = process.env["ANTHROPIC_MODEL"] ?? "claude-opus-5-5";

type Effort = "low" | "medium" | "high" | "xhigh" | "max";
const EFFORT_LEVELS: readonly Effort[] = ["low", "medium", "high", "xhigh", "max"];
const envEffort = process.env["ANTHROPIC_EFFORT"] as Effort | undefined;
// Default "medium" (Opus 5.5's own default), set explicitly so it doesn't change with the model.
const EFFORT: Effort = envEffort && EFFORT_LEVELS.includes(envEffort) ? envEffort : "medium";
if (envEffort && EFFORT !== envEffort) {
  console.warn(
    `Ignoring invalid ANTHROPIC_EFFORT "${envEffort}" (expected one of ${EFFORT_LEVELS.join(", ")}); using "${EFFORT}".`
  );
}

/** Stop reasons where output was cut off, so tool inputs in the turn may be truncated. */
const CUT_OFF_STOP_REASONS: ReadonlySet<string> = new Set(["max_tokens", "model_context_window_exceeded"]);

/**
 * BetaMessageStream rejects with a plain AnthropicError (not an APIError) when the
 * model's streamed tool input isn't valid JSON. That is worth one retry; API errors
 * already get the SDK's own retries, so they're rethrown.
 */
function isToolJsonParseError(err: unknown): boolean {
  return err instanceof Anthropic.AnthropicError && !(err instanceof Anthropic.APIError);
}

// Thinking counts toward max_tokens, so leave room for it as well as the report.
const MAX_TOKENS = 64000;

// ── Callbacks for live CLI progress ──────────────────────────────────────────

export interface AgentCallbacks {
  onToolCall?: (name: string) => void;
  onToolResult?: (name: string, success: boolean) => void;
  onIteration?: (n: number) => void;
  onThinking?: (text: string) => void;
}

/** Minimal client surface the loop needs; lets tests inject a fake. */
type StreamParams = Parameters<Anthropic["beta"]["messages"]["stream"]>[0];
export interface AgentClient {
  beta: {
    messages: {
      stream(params: StreamParams): { finalMessage(): Promise<Anthropic.Beta.BetaMessage> };
    };
  };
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
  callbacks: AgentCallbacks = {},
  client: AgentClient = new Anthropic()
): Promise<AgentState> {
  // Auto-detect type if not set
  if (input.type === "unknown") {
    input.type = detectInputType(input.raw);
  }

  const state: AgentState = {
    messages: [{ role: "user", content: buildUserMessage(input) }],
    toolCalls: [],
    iterations: 0,
    report: null,
  };

  let cutOff = false;

  while (state.iterations < MAX_ITERATIONS) {
    state.iterations++;
    callbacks.onIteration?.(state.iterations);

    // ── Call Claude ────────────────────────────────────────────────────────
    // Streamed so long thinking + large tool inputs don't hit HTTP timeouts.
    // Server-side fallbacks re-run the request on another model if a safety
    // classifier declines it (SSO/security material can trip the cyber filter).
    const callClaude = () =>
      client.beta.messages
        .stream({
          model: MODEL,
          max_tokens: MAX_TOKENS,
          thinking: { type: "adaptive", display: "summarized" },
          output_config: { effort: EFFORT },
          betas: ["server-side-fallback-2026-07-01"],
          fallbacks: "default",
          system: AUDIT_METHOD,
          tools: toAnthropicTools(TOOL_DEFINITIONS),
          messages: state.messages,
        })
        .finalMessage();

    let response: Anthropic.Beta.BetaMessage;
    try {
      response = await callClaude();
    } catch (err) {
      if (!isToolJsonParseError(err)) throw err;
      response = await callClaude(); // one retry; a second failure propagates
    }

    // Emit reasoning summaries and any interim text
    for (const block of response.content) {
      if (block.type === "thinking" && block.thinking.trim()) {
        callbacks.onThinking?.(block.thinking.trim());
      } else if (block.type === "text" && block.text.trim()) {
        callbacks.onThinking?.(block.text.trim());
      }
    }

    // Declined by every model in the fallback chain: stop with an explanation.
    if (response.stop_reason === "refusal") {
      const category = response.stop_details?.category ?? "unspecified";
      state.report = {
        summary:
          `The model declined to analyze this input (refusal category: ${category}). ` +
          "Remove any content unrelated to the SSO failure and try again.",
        protocol: "unknown",
        issues: [],
        toolCallsUsed: state.toolCalls.map((c) => c.name),
        rawFindings: { refusal: response.stop_details ?? null },
      };
      break;
    }

    // Add the assistant turn to history. Without a fallback block it is sent back
    // unmodified (thinking included); after a fallback, the declined model's
    // thinking and tool calls are left out (see contentForResend).
    const content = contentForResend(response.content);
    state.messages.push({ role: "assistant", content });

    // Output was cut off: any tool input in this turn may be truncated, so don't run it.
    if (response.stop_reason !== null && CUT_OFF_STOP_REASONS.has(response.stop_reason)) {
      cutOff = true;
      break;
    }

    // Extract tool_use blocks from the content being sent back, so every
    // tool_result pairs with a tool_use in history.
    const toolUseBlocks = content.filter(
      (b): b is Anthropic.Beta.BetaToolUseBlock => b.type === "tool_use"
    );

    // No tools called → agent finished its reasoning
    if (toolUseBlocks.length === 0) break;

    // ── Execute all tools in parallel ──────────────────────────────────────
    const executions = await Promise.all(
      toolUseBlocks.map(async (block) => {
        callbacks.onToolCall?.(block.name);

        // executeTool validates the input against the tool's schema first
        const result = await executeTool(block.name, block.input);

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
      summary: cutOff
        ? "The model's output was cut off before a report was produced. " +
          "Review the tool call log for partial findings, or retry with a smaller input."
        : "The agent completed analysis but did not generate a structured report. " +
          "Review the tool call log for findings.",
      protocol: "unknown",
      issues: [],
      toolCallsUsed: state.toolCalls.map((c) => c.name),
      rawFindings: {},
    };
  }

  return state;
}
