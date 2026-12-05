import { describe, it, expect } from "vitest";
import { EVIDENCE, evidenceFor, harKindFor, executeTool } from "../../src/index.js";

describe("evidence", () => {
  it("has exactly the 10 kinds", () => {
    expect(EVIDENCE.map((e) => e.kind).sort()).toEqual([
      "adfs-event-log", "entra-sign-in-logs", "google-audit-log", "har-chrome", "har-edge",
      "har-firefox", "har-safari", "okta-system-log", "ping-logs", "saml-tracer",
    ]);
  });
  it("every item warns about privacy", () => {
    for (const e of EVIDENCE) expect(e.privacyWarning.toLowerCase()).toContain("never post");
  });
  it("evidenceFor idp returns log, saml-tracer, har", () => {
    expect(evidenceFor({ idp: "entra" }).map((e) => e.kind)).toEqual(["entra-sign-in-logs", "saml-tracer", "har-chrome"]);
    expect(evidenceFor({ idp: "okta", browser: "safari" }).map((e) => e.kind).at(-1)).toBe("har-safari");
  });
  it("evidenceFor unknown idp with browser", () => {
    expect(evidenceFor({ idp: "unknown", browser: "firefox" }).map((e) => e.kind)).toEqual(["saml-tracer", "har-firefox"]);
    expect(evidenceFor({})).toEqual([]);
  });
  it("evidenceFor unknown idp without browser returns generic captures", () => {
    expect(evidenceFor({ idp: "unknown" }).map((e) => e.kind)).toEqual(["saml-tracer", "har-chrome"]);
  });
  it("every item has a non-empty https sourceUrl", () => {
    for (const e of EVIDENCE) expect(e.sourceUrl.startsWith("https://")).toBe(true);
  });
  it("harKindFor defaults to chrome", () => {
    expect(harKindFor()).toBe("har-chrome");
    expect(harKindFor("other")).toBe("har-chrome");
    expect(harKindFor("edge")).toBe("har-edge");
  });
});

describe("collect_evidence_instructions", () => {
  it("returns one kind", async () => {
    const r = await executeTool("collect_evidence_instructions", { kind: "har-firefox" });
    expect(r.success).toBe(true);
    if (r.success) expect((r.data as { instructions: { kind: string }[] }).instructions[0]!.kind).toBe("har-firefox");
  });
  it("lists available with no input", async () => {
    const r = await executeTool("collect_evidence_instructions", {});
    expect(r.success).toBe(true);
    if (r.success) expect((r.data as { available: unknown[] }).available.length).toBe(10);
  });
  it("rejects an unknown browser", async () => {
    const r = await executeTool("collect_evidence_instructions", { browser: "opera" });
    expect(r.success).toBe(false);
    if (!r.success) expect(r.error).toContain("INVALID_INPUT");
  });
});
