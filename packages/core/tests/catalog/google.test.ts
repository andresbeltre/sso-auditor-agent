import { describe, it, expect } from "vitest";
import { GOOGLE_ENTRIES } from "../../src/catalog/google.js";
import { findEntries, matchMessage } from "../../src/catalog/index.js";

describe("google catalog", () => {
  it("has 8-15 entries, all google", () => {
    expect(GOOGLE_ENTRIES.length).toBeGreaterThanOrEqual(8);
    expect(GOOGLE_ENTRIES.length).toBeLessThanOrEqual(15);
    for (const e of GOOGLE_ENTRIES) expect(e.idp).toBe("google");
  });
  for (const code of ["app_not_configured_for_user", "app_not_enabled_for_user", "redirect_uri_mismatch", "invalid_client", "admin_policy_enforced", "org_internal"]) {
    it(`finds ${code}`, () => {
      expect(findEntries(code, "google")[0].code).toBe(code);
    });
  }
  it("matches message-only entries", () => {
    expect(
      matchMessage("SP-initiated Flow Invalid request, ACS URL in request https://sp.example.com/acs doesn't match configured ACS URL https://sp.example.com/other.", "google")[0].code,
    ).toBe("google:msg:acs-url-mismatch");
    expect(matchMessage("Invalid idpid provided in the url", "google")[0].code).toBe("google:msg:invalid-idpid");
  });
});
