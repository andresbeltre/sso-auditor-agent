import { describe, expect, it } from "vitest";
import { toCallToolResult } from "../src/tools.js";

describe("toCallToolResult", () => {
  it("always returns valid JSON text for success without data", () => {
    const result = toCallToolResult({ success: true, data: undefined } as never);
    const first = result.content[0];
    expect(first?.type === "text" ? first.text : "").toBe("null");
  });
});
