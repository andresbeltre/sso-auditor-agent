import { describe, it, expect } from "vitest";
import { createSession } from "../src/session.js";
import { summarizeArtifact } from "../src/tools/summaries.js";

function summarize(text: string): Record<string, unknown> {
  const session = createSession({ allowedRoots: null, env: {} });
  const a = session.addArtifact(text, { origin: "pasted" });
  expect(a.type).toBe("error_code");
  return session.masker.deep(summarizeArtifact(a, session.masker)) as Record<string, unknown>;
}

describe("summarizeArtifact on one-line inputs", () => {
  it.each([
    "AADSTS50105",
    "AADSTS99999999", // vendor format, not in the catalog
    "E0000004",
    "MSIS7012",
    "urn:oasis:names:tc:SAML:2.0:status:Responder",
    "invalid_grant",
    "access_denied",
    "interaction_required",
    "invalid_client",
    "unauthorized_client",
  ])("shows the code %s", (code) => {
    expect(summarize(code).code).toBe(code);
  });

  it.each(["john_smith", "jane_doe_contoso", "Jane Doeberg", "pat_example_42", "E1234567"])(
    "does not show %s",
    (value) => {
      const s = summarize(value);
      expect(s.code).toBeUndefined();
      expect(JSON.stringify(s)).not.toContain(value);
      expect(s.length).toBe(value.length);
    },
  );

  it("keeps a code but hides personal text on the same line", () => {
    const s = summarize("AADSTS50105 john_smith");
    expect(s.code).toBeUndefined();
    expect(JSON.stringify(s)).not.toContain("john_smith");
    expect(s.errorCodes).toEqual(["AADSTS50105"]);
  });

  it("does not list an employee-number-shaped value as an Okta code", () => {
    const s = summarize("user E7654321 locked");
    expect(JSON.stringify(s)).not.toContain("E7654321");
  });

  it("lists a standard OAuth code that is not in the catalog", () => {
    const s = summarize("unsupported_response_type for bob_smith");
    expect(JSON.stringify(s)).not.toContain("bob_smith");
    expect(s.errorCodes).toEqual(["unsupported_response_type"]);
  });

  it("keeps a catalog code with message text but hides the text", () => {
    const s = summarize("invalid_grant: token for john_smith expired");
    expect(JSON.stringify(s)).not.toContain("john_smith");
    expect(s.errorCodes).toEqual(["invalid_grant"]);
  });
});
