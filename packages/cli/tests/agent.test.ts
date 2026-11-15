import { describe, it, expect, vi, afterEach } from "vitest";
import Anthropic from "@anthropic-ai/sdk";
import { AUDIT_METHOD } from "@sso-auditor/core";
import { runAgent, type AgentClient } from "../src/agent/agent.js";

type Params = Parameters<AgentClient["beta"]["messages"]["stream"]>[0];

function fakeClient(responses: (Partial<Anthropic.Beta.BetaMessage> | Error)[]) {
  const calls: Params[] = [];
  let i = 0;
  const client = {
    calls,
    beta: {
      messages: {
        stream(params: Params) {
          // Snapshot: the loop keeps mutating state.messages after the call.
          calls.push({ ...params, messages: [...params.messages] });
          const next = responses[i++];
          return {
            finalMessage: async () => {
              if (next instanceof Error) throw next;
              return next as Anthropic.Beta.BetaMessage;
            },
          };
        },
      },
    },
  };
  return client as unknown as AgentClient & { calls: Params[] };
}

describe("runAgent", () => {
  it("runs tools, stops at the report and sends the agreed request settings", async () => {
    const client = fakeClient([
      { stop_reason: "tool_use", content: [{ type: "tool_use", id: "t1", name: "lookup_error_code", input: { code: "AADSTS50105" } }] },
      { stop_reason: "tool_use", content: [{ type: "tool_use", id: "t2", name: "generate_diagnosis_report",
          input: { summary: "User not assigned.", protocol: "saml", issues: [] } }] },
    ] as Partial<Anthropic.Beta.BetaMessage>[]);
    const state = await runAgent({ raw: "AADSTS50105", type: "error_code" }, {}, client);
    expect(state.report?.summary).toBe("User not assigned.");
    expect(state.report?.toolCallsUsed).toEqual(["lookup_error_code", "generate_diagnosis_report"]);
    const p = client.calls[0]!;
    expect(p.model).toBe("claude-opus-5-5");
    expect(p.system).toBe(AUDIT_METHOD);
    expect(p.max_tokens).toBe(64000);
    expect(p.output_config).toEqual({ effort: "medium" });
    expect(p.thinking).toEqual({ type: "adaptive", display: "summarized" });
    expect(p.betas).toEqual(["server-side-fallback-2026-07-01"]);
    expect((p as { fallbacks?: unknown }).fallbacks).toBe("default");
    expect((p.tools ?? []).every((t) => (t as { eager_input_streaming?: boolean }).eager_input_streaming === true)).toBe(true);
    expect(client.calls).toHaveLength(2);
  });

  it("stops with an explanatory report on refusal", async () => {
    const client = fakeClient([
      { stop_reason: "refusal", content: [], stop_details: { type: "refusal", category: "cyber", explanation: "" } },
    ] as unknown as Partial<Anthropic.Beta.BetaMessage>[]);
    const state = await runAgent({ raw: "x", type: "unknown" }, {}, client);
    expect(state.iterations).toBe(1);
    expect(state.report?.summary).toContain("declined");
    expect(state.report?.summary).toContain("cyber");
  });

  it("does not run tools when output hit max_tokens", async () => {
    const client = fakeClient([
      { stop_reason: "max_tokens", content: [{ type: "tool_use", id: "t1", name: "lookup_error_code", input: { code: "AADSTS50105" } }] },
    ] as Partial<Anthropic.Beta.BetaMessage>[]);
    const state = await runAgent({ raw: "AADSTS50105", type: "error_code" }, {}, client);
    expect(state.toolCalls).toHaveLength(0);
  });

  it("does not run tools when the context window was exceeded", async () => {
    const client = fakeClient([
      { stop_reason: "model_context_window_exceeded", content: [{ type: "tool_use", id: "t1", name: "lookup_error_code", input: { code: "AADSTS50105" } }] },
    ] as Partial<Anthropic.Beta.BetaMessage>[]);
    const state = await runAgent({ raw: "AADSTS50105", type: "error_code" }, {}, client);
    expect(state.toolCalls).toHaveLength(0);
    expect(client.calls).toHaveLength(1);
  });

  it("says the output was cut off when no report was produced after a cut-off stop", async () => {
    for (const stop_reason of ["max_tokens", "model_context_window_exceeded"] as const) {
      const client = fakeClient([{ stop_reason, content: [] }] as Partial<Anthropic.Beta.BetaMessage>[]);
      const state = await runAgent({ raw: "AADSTS50105", type: "error_code" }, {}, client);
      expect(state.report?.summary).toContain("cut off before a report was produced");
      expect(state.report?.summary).not.toContain("completed analysis");
    }
  });

  it("keeps the generic summary when the agent ends normally without a report", async () => {
    const client = fakeClient([{ stop_reason: "end_turn", content: [{ type: "text", text: "done" }] }] as Partial<Anthropic.Beta.BetaMessage>[]);
    const state = await runAgent({ raw: "AADSTS50105", type: "error_code" }, {}, client);
    expect(state.report?.summary).toContain("completed analysis");
  });

  it("after a fallback, runs only post-fallback tools and resends the turn without pre-fallback thinking/tool_use", async () => {
    const fallback = { type: "fallback", from: { model: "claude-opus-5-5" }, to: { model: "claude-sonnet-5" }, trigger: { type: "refusal" } };
    const content = [
      { type: "thinking", thinking: "declined model thinking", signature: "s0" },
      { type: "tool_use", id: "t0", name: "lookup_error_code", input: { code: "AADSTS00000" } },
      fallback,
      { type: "thinking", thinking: "fallback model thinking", signature: "s1" },
      { type: "tool_use", id: "t1", name: "lookup_error_code", input: { code: "AADSTS50105" } },
    ];
    const client = fakeClient([
      { stop_reason: "tool_use", content },
      { stop_reason: "end_turn", content: [] },
    ] as unknown as Partial<Anthropic.Beta.BetaMessage>[]);
    const state = await runAgent({ raw: "AADSTS50105", type: "error_code" }, {}, client);

    expect(state.toolCalls.map((c) => c.input)).toEqual([{ code: "AADSTS50105" }]);
    const sent = client.calls[1]!.messages;
    expect(sent[1]).toEqual({ role: "assistant", content: [fallback, content[3], content[4]] });
    const results = sent[2]!.content as { tool_use_id: string }[];
    expect(results.map((r) => r.tool_use_id)).toEqual(["t1"]);
  });

  it("pushes the assistant turn unchanged when there is no fallback block", async () => {
    const content = [
      { type: "thinking", thinking: "plan", signature: "s0" },
      { type: "tool_use", id: "t0", name: "lookup_error_code", input: { code: "AADSTS50105" } },
    ];
    const client = fakeClient([
      { stop_reason: "tool_use", content },
      { stop_reason: "end_turn", content: [] },
    ] as unknown as Partial<Anthropic.Beta.BetaMessage>[]);
    await runAgent({ raw: "AADSTS50105", type: "error_code" }, {}, client);
    expect(client.calls[1]!.messages[1]).toEqual({ role: "assistant", content });
  });

  it("retries an iteration once when streaming fails to parse tool JSON", async () => {
    const client = fakeClient([
      new Anthropic.AnthropicError("Unable to parse tool parameter JSON from model. Please retry your request or adjust your prompt."),
      { stop_reason: "tool_use", content: [{ type: "tool_use", id: "t2", name: "generate_diagnosis_report",
          input: { summary: "User not assigned.", protocol: "saml", issues: [] } }] },
    ] as (Partial<Anthropic.Beta.BetaMessage> | Error)[]);
    const state = await runAgent({ raw: "AADSTS50105", type: "error_code" }, {}, client);
    expect(state.report?.summary).toBe("User not assigned.");
    expect(state.iterations).toBe(1);
    expect(client.calls).toHaveLength(2);
  });

  it("rethrows if the tool-JSON parse failure happens twice in a row", async () => {
    const err = () => new Anthropic.AnthropicError("Unable to parse tool parameter JSON from model.");
    const client = fakeClient([err(), err(), { stop_reason: "end_turn", content: [] }] as (Partial<Anthropic.Beta.BetaMessage> | Error)[]);
    await expect(runAgent({ raw: "x", type: "error_code" }, {}, client)).rejects.toThrow("Unable to parse tool parameter JSON");
    expect(client.calls).toHaveLength(2);
  });

  it("does not retry API errors", async () => {
    const client = fakeClient([
      new Anthropic.APIError(500, undefined, "server exploded", undefined),
      { stop_reason: "end_turn", content: [] },
    ] as (Partial<Anthropic.Beta.BetaMessage> | Error)[]);
    await expect(runAgent({ raw: "x", type: "error_code" }, {}, client)).rejects.toThrow("server exploded");
    expect(client.calls).toHaveLength(1);
  });
});

describe("ANTHROPIC_EFFORT", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
    vi.resetModules();
  });

  it("warns once and falls back to medium for an invalid value", async () => {
    vi.stubEnv("ANTHROPIC_EFFORT", "turbo");
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.resetModules();
    const mod = await import("../src/agent/agent.js");
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0]![0])).toContain("turbo");
    expect(String(warn.mock.calls[0]![0])).toContain("medium");
    const client = fakeClient([
      { stop_reason: "end_turn", content: [] },
      { stop_reason: "end_turn", content: [] },
    ] as Partial<Anthropic.Beta.BetaMessage>[]);
    await mod.runAgent({ raw: "x", type: "error_code" }, {}, client);
    await mod.runAgent({ raw: "x", type: "error_code" }, {}, client);
    expect(client.calls[0]!.output_config).toEqual({ effort: "medium" });
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it("does not warn for a valid value or when unset", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.stubEnv("ANTHROPIC_EFFORT", "high");
    vi.resetModules();
    await import("../src/agent/agent.js");
    vi.stubEnv("ANTHROPIC_EFFORT", "");
    vi.resetModules();
    await import("../src/agent/agent.js");
    expect(warn).not.toHaveBeenCalled();
  });
});
