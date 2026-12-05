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

  it("drops unknown block types before the boundary and keeps them after it", () => {
    const content = [
      b({ type: "text", text: "a" }),
      b({ type: "future_internal_block", data: "x" }),
      b(fb(0)),
      b({ type: "future_internal_block", data: "y" }),
    ];
    expect(contentForResend(content)).toEqual([content[0], content[2], content[3]]);
  });

  it("keeps server_tool_use only with a real *_tool_result of the same id before the boundary", () => {
    const content = [
      b({ type: "server_tool_use", id: "srv1", name: "web_search", input: {} }),
      b({ type: "web_search_tool_result", tool_use_id: "srv1", content: [] }),
      b({ type: "server_tool_use", id: "srv2", name: "web_search", input: {} }),
      b({ type: "text", text: "decoy", tool_use_id: "srv2" }),
      b({ type: "server_tool_use", id: "srv3", name: "web_fetch", input: {} }),
      b({ type: "web_fetch_tool_result", tool_use_id: "nope", content: {} }),
      b({ type: "mcp_tool_use", id: "mcp1", name: "x", server_name: "s", input: {} }),
      b({ type: "mcp_tool_result", tool_use_id: "mcp1", content: [] }),
      b(fb(0)),
      b({ type: "web_fetch_tool_result", tool_use_id: "srv3", content: {} }),
    ];
    expect(contentForResend(content)).toEqual([content[0], content[1], content[3], content[8], content[9]]);
  });
});
