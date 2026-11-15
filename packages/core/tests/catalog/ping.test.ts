import { describe, it, expect } from "vitest";
import { PING_ENTRIES } from "../../src/catalog/ping.js";
import { findEntries, matchMessage } from "../../src/catalog/index.js";

describe("Ping catalog", () => {
  it("has 8-15 entries, all idp ping", () => {
    expect(PING_ENTRIES.length).toBeGreaterThanOrEqual(8);
    expect(PING_ENTRIES.length).toBeLessThanOrEqual(15);
    for (const e of PING_ENTRIES) expect(e.idp).toBe("ping");
  });

  it("finds documented vendor codes", () => {
    for (const c of ["AUTHZ_001", "REQ_001", "REQ_009", "SAML_005", "SAML_200", "SAML_214", "SAML_202", "unauthorized_client", "invalid_scope"]) {
      expect(findEntries(c, "ping")[0]?.idp, c).toBe("ping");
    }
    expect(findEntries("REQ_009", "ping")[0]!.code).toBe("REQ_001");
  });

  const samples: [string, string][] = [
    ["Unexpected System Error. Reference: 1a2b3c", "ping:msg:pf-incoming-binding-not-enabled"],
    ["Connection status: partner not active", "ping:msg:pf-partner-not-active"],
    ["Invalid redirect_uri", "ping:msg:pf-invalid-redirect-uri"],
    ["ERROR Unknown or invalid client_id", "ping:msg:pf-unknown-client-id"],
    ["Redirect URI mismatch", "ping:msg:p1-redirect-uri-mismatch"],
    ["The request could not be completed. One or more validation errors were in the request.", "ping:msg:p1-redirect-uri-mismatch"],
    ["Audit event: User Access Denied", "ping:msg:p1-user-denied-application-access"],
  ];
  for (const [text, code] of samples) {
    it(`matches "${text}"`, () => {
      expect(matchMessage(text, "ping")[0]?.code).toBe(code);
    });
  }

  it("finds the signature entry by code key", () => {
    expect(findEntries("ping:msg:pf-signature-verification-failure", "ping")[0]?.idp).toBe("ping");
  });
});
