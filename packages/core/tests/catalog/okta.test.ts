import { describe, it, expect } from "vitest";
import { findEntries, matchMessage } from "../../src/catalog/index.js";
import { OKTA_ENTRIES } from "../../src/catalog/okta.js";

describe("Okta catalog", () => {
  it("has 15-25 entries, all idp okta", () => {
    expect(OKTA_ENTRIES.length).toBeGreaterThanOrEqual(15);
    expect(OKTA_ENTRIES.length).toBeLessThanOrEqual(25);
    for (const e of OKTA_ENTRIES) expect(e.idp).toBe("okta");
  });

  it.each(["E0000004", "E0000006", "E0000011"])("finds %s first", (code) => {
    expect(findEntries(code, "okta")[0]!.code).toBe(code);
  });

  it("finds oauth errors for okta", () => {
    expect(findEntries("invalid_client", "okta")[0]!.idp).toBe("okta");
  });

  const samples: [string, string][] = [
    // triage sample
    ["400 Bad Request: The 'redirect_uri' parameter must be a Login redirect URI in the client app settings.", "okta:msg:redirect-uri-not-login-redirect-uri"],
    // triage sample
    ["error=access_denied&error_description=User is not assigned to the client application.", "okta:msg:user-not-assigned-to-client-application"],
    ["403 App Not Assigned. Sorry, you cannot access Example App because you are not assigned this app in Okta.", "okta:msg:app-not-assigned-403"],
    ["Policy evaluation failed for this request, please check the policy configurations.", "okta:msg:policy-evaluation-failed"],
    ["You are not allowed to access this app. To request access, contact an admin.", "okta:msg:not-allowed-to-access-this-app"],
    ["Browser requests to the token endpoint must use Proof Key for Code Exchange.", "okta:msg:browser-token-request-requires-pkce"],
    ["A client_id must be provided in the request.", "okta:msg:client-id-must-be-provided"],
    ["The client_assertion token is expired.", "okta:msg:client-assertion-expired"],
    ["400: Bad Request Error Code: GENERAL_NONSUCCESS", "okta:msg:general-nonsuccess-idp-issuer-mismatch"],
    ["Unable to sign in", "okta:msg:unable-to-sign-in"],
    ["400 Bad Request: The \"post_logout_redirect_uri\" parameter must be a Logout redirect URI in the client app settings.", "okta:msg:post-logout-redirect-uri-not-registered"],
  ];
  const vendorSamples: [string, string][] = [
    ["Password is expired and must be changed.", "E0000064"],
    ["Authentication failed", "E0000004"],
    ["You do not have permission to perform the requested action", "E0000006"],
    ["Invalid token provided", "E0000011"],
    ["User Locked", "E0000069"],
    ["The username and/or the password you entered is incorrect. Please try again.", "E0000207"],
    ["error=invalid_grant error_description=The authorization code is invalid or has expired.", "invalid_grant"],
    ["error=invalid_client error_description=Client authentication failed. Either the client or the client credentials are invalid", "invalid_client"],
  ];
  it.each(vendorSamples)("matches vendor wording %#", (text, code) => {
    expect(matchMessage(text, "okta")[0]!.code).toBe(code);
  });

  it.each(samples)("matches message sample %#", (text, code) => {
    expect(matchMessage(text, "okta")[0]!.code).toBe(code);
  });

  it("has a sample for every message-only entry", () => {
    const covered = new Set(samples.map((s) => s[1]));
    for (const e of OKTA_ENTRIES.filter((x) => x.codeKind === "message-only")) {
      expect(covered.has(e.code), e.code).toBe(true);
    }
  });
});
