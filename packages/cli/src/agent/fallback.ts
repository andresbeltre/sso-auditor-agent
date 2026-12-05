import type Anthropic from "@anthropic-ai/sdk";

type Block = Anthropic.Beta.BetaContentBlock;

/** A server-tool result block (`web_search_tool_result`, `web_fetch_tool_result`, ...). */
function isServerToolResult(b: Block): b is Block & { tool_use_id: string } {
  return (
    b.type.endsWith("_tool_result") &&
    "tool_use_id" in b &&
    typeof (b as { tool_use_id?: unknown }).tool_use_id === "string"
  );
}

/**
 * Prepares an assistant turn's content to be sent back in the next request.
 *
 * With server-side fallbacks, a model that declines mid-stream leaves its partial
 * output in the turn, then a `fallback` block, then the fallback model's output.
 * Anthropic's rule: before the final `fallback` block, omit thinking,
 * redacted_thinking and tool_use blocks, any server_tool_use without its matching
 * server-tool result, and any other unrecognized model-internal block type. Text
 * blocks, paired server-tool blocks and everything after the boundary echo
 * normally; the fallback block stays exactly where it appeared.
 *
 * This is an allow-list: before the boundary only `text`, earlier `fallback`
 * blocks, and a `server_tool_use` together with a `*_tool_result` block carrying
 * its id (both before the boundary) are kept. Everything else is dropped, so a
 * block type added to the API later is never resent from a declined model.
 * No `tool_result` should be sent for a dropped `tool_use`.
 *
 * Content with no `fallback` block is returned as-is (same array).
 */
export function contentForResend(content: Block[]): Block[] {
  const last = content.map((b) => b.type).lastIndexOf("fallback");
  if (last === -1) return content;

  const before = content.slice(0, last);
  const serverUseIds = new Set(
    before.flatMap((b) => (b.type === "server_tool_use" ? [b.id] : []))
  );
  const resultIds = new Set(before.filter(isServerToolResult).map((b) => b.tool_use_id));

  const kept = before.filter((b) => {
    if (b.type === "text" || b.type === "fallback") return true;
    if (b.type === "server_tool_use") return resultIds.has(b.id);
    if (isServerToolResult(b)) return serverUseIds.has(b.tool_use_id);
    return false;
  });
  return [...kept, ...content.slice(last)];
}
