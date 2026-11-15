import type Anthropic from "@anthropic-ai/sdk";

type Block = Anthropic.Beta.BetaContentBlock;

/** Block types from a declined model that must not be sent back before the last `fallback` block. */
const DROPPED_BEFORE_FALLBACK = new Set<Block["type"]>(["thinking", "redacted_thinking", "tool_use"]);

/**
 * Prepares an assistant turn's content to be sent back in the next request.
 *
 * With server-side fallbacks, a model that declines mid-stream leaves its partial
 * output in the turn, then a `fallback` block, then the fallback model's output.
 * Per the SDK docs for `BetaFallbackBlockParam`, some blocks from before the turn's
 * final `fallback` block must be left out: `thinking`, `redacted_thinking`,
 * `tool_use`, and any `server_tool_use` without a matching result block. The
 * `fallback` block stays in its original position, and everything after it is
 * kept unmodified. No `tool_result` should be sent for a dropped `tool_use`.
 *
 * Content with no `fallback` block is returned as-is (same array).
 */
export function contentForResend(content: Block[]): Block[] {
  const last = content.map((b) => b.type).lastIndexOf("fallback");
  if (last === -1) return content;

  const before = content.slice(0, last);
  const answeredServerToolIds = new Set(
    before.flatMap((b) =>
      "tool_use_id" in b && typeof b.tool_use_id === "string" ? [b.tool_use_id] : []
    )
  );
  const kept = before.filter((b) => {
    if (DROPPED_BEFORE_FALLBACK.has(b.type)) return false;
    if (b.type === "server_tool_use") return answeredServerToolIds.has(b.id);
    return true;
  });
  return [...kept, ...content.slice(last)];
}
