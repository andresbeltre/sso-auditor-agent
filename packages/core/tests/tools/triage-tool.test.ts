import { describe, it, expect } from "vitest";
import { triageError, executeTool } from "../../src/index.js";

describe("triageError", () => {
  it("exact code", () => {
    const r = triageError({ error_code: "AADSTS50105" });
    expect(r.match).toBe("exact");
    expect(r.confidence).toBe("high");
    expect(r.idp).toBe("entra");
    expect(r.fixSide).toBe("idp");
    expect(r.solvableNow).toBe(true);
    expect(r.nextEvidence).toEqual([]);
    expect(r.fixSteps.length).toBeGreaterThan(0);
    expect(new URL(r.sourceUrl!).host).toBe("learn.microsoft.com");
  });
  it("extracts code from message text", () => {
    const r = triageError({ message_text: "Sorry... AADSTS50105: Your administrator has configured the application to block users." });
    expect(r.match).toBe("exact");
    expect(r.code).toBe("AADSTS50105");
  });
  it("noisy code", () => {
    expect(triageError({ error_code: "  aadsts50105: the signed in user  " }).match).toBe("exact");
  });
  it("unknown code", () => {
    const r = triageError({ error_code: "AADSTS99999999" });
    expect(r.match).toBe("none");
    expect(r.idp).toBe("entra");
    expect(r.idpSource).toBe("code");
    expect(r.causes).toEqual([]);
    expect(r.fixSteps).toEqual([]);
    expect(r.fixSide).toBe("unknown");
    expect(r.solvableNow).toBe(false);
    expect(r.notes.some((n) => n.includes("https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes"))).toBe(true);
    expect(r.nextEvidence[0]?.kind).toBe("entra-sign-in-logs");
  });
  it("idp conflict", () => {
    const r = triageError({ error_code: "AADSTS50105", idp: "okta" });
    expect(r.match).toBe("exact");
    expect(r.confidence).toBe("medium");
    expect(r.solvableNow).toBe(false);
    expect(r.notes.some((n) => n.includes("okta") && n.includes("entra"))).toBe(true);
  });
  it("message only", () => {
    const r = triageError({ message_text: "error=access_denied&error_description=User is not assigned to the client application." });
    expect(r.match).toBe("message");
    expect(r.idp).toBe("okta");
  });
  it("url only", () => {
    const r = triageError({ url: "https://example.okta.com/app/x/sso/saml" });
    expect(r.match).toBe("none");
    expect(r.idp).toBe("okta");
    expect(r.idpSource).toBe("url");
    expect(r.nextEvidence.map((e) => e.kind)).toEqual(["okta-system-log", "saml-tracer", "har-chrome"]);
  });
  it("browser", () => {
    const kinds = triageError({ error_code: "AADSTS99999999", browser: "firefox" }).nextEvidence.map((e) => e.kind);
    expect(kinds).toContain("har-firefox");
    expect(kinds).not.toContain("har-chrome");
  });
  it("identifiers", () => {
    const r = triageError({ error_code: "AADSTS50105", correlation_id: "abc", timestamp: "2026-11-15T10:00:00Z" });
    expect(r.identifiers.correlationId).toBe("abc");
    expect(r.identifiers.howToUse).toMatch(/sign-in logs/i);
  });
});

describe("triage_error tool", () => {
  it("empty input fails", async () => {
    expect(await executeTool("triage_error", {})).toEqual({
      success: false, error: "Provide at least one of error_code, message_text or url.",
    });
  });
  it("returns triage data", async () => {
    const r = await executeTool("triage_error", { error_code: "AADSTS50105" });
    expect(r.success && (r.data as { match: string }).match).toBe("exact");
  });
});
