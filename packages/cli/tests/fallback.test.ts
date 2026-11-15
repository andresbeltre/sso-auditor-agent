import { describe, it, expect } from "vitest";
import type Anthropic from "@anthropic-ai/sdk";
import { contentForResend } from "../src/agent/fallback.js";

type Block = Anthropic.Beta.BetaContentBlock;
const fb = (n: number) => ({ type: "fallback", from: { model: `m${n}` }, to: { model: `m${n + 1}` }, trigger: null });
const b = (x: object) => x as unknown as Block;

describe("contentForResend", () => {
  it("returns content unchanged when there is no fallback block", () => {
    const content = [b({ type: "thinking", thinking: "t", signature: "s" }), b({ type: "tool_use", id: "t0", name: "x", input: {} })];
    expect(contentForResend(content)).toBe(content);
  });

  it("drops thinking, redacted_thinking, tool_use and unpaired server_tool_use before the last fallback", () => {
    const content = [
      b({ type: "thinking", thinking: "a", signature: "s" }),
      b({ type: "redacted_thinking", data: "x" }),
      b({ type: "text", text: "partial" }),
      b({ type: "tool_use", id: "t0", name: "x", input: {} }),
      b({ type: "server_tool_use", id: "srv_paired", name: "web_search", input: {} }),
      b({ type: "web_search_tool_result", tool_use_id: "srv_paired", content: [] }),
      b({ type: "server_tool_use", id: "srv_unpaired", name: "web_search", input: {} }),
      b(fb(0)),
      b({ type: "thinking", thinking: "between", signature: "s" }),
      b(fb(1)),
      b({ type: "thinking", thinking: "final", signature: "s" }),
      b({ type: "tool_use", id: "t1", name: "x", input: {} }),
    ];
    expect(contentForResend(content)).toEqual([
      content[2], content[4], content[5], content[7], content[9], content[10], content[11],
    ]);
  });
});
