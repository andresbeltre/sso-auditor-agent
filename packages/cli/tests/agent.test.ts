import { describe, it, expect } from "vitest";
import type Anthropic from "@anthropic-ai/sdk";
import { AUDIT_METHOD } from "@sso-auditor/core";
import { runAgent, type AgentClient } from "../src/agent/agent.js";

type Params = Parameters<AgentClient["beta"]["messages"]["stream"]>[0];

function fakeClient(responses: Partial<Anthropic.Beta.BetaMessage>[]) {
  const calls: Params[] = [];
  let i = 0;
  const client = {
    calls,
    beta: {
      messages: {
        stream(params: Params) {
          calls.push(params);
          const next = responses[i++];
          return { finalMessage: async () => next as Anthropic.Beta.BetaMessage };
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
});
