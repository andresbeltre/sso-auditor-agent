import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { SETUP_GUIDES } from "../src/setup/index.js";
import { renderSetupDoc } from "../../../scripts/gen-setup-doc.mjs";

const DOC = fileURLToPath(new URL("../../../docs/setup-coverage.md", import.meta.url));

describe("docs/setup-coverage.md", () => {
  it("matches the generator output (run `npm run docs:setup` after guide changes)", () => {
    const expected = (renderSetupDoc as (g: unknown) => string)(SETUP_GUIDES);
    expect(readFileSync(DOC, "utf8"), "docs/setup-coverage.md is stale: run `npm run docs:setup`").toBe(expected);
  });
});
