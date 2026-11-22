import { describe, it, expect } from "vitest";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { executeTool, TOOL_DEFINITIONS } from "../../src/tools/registry.js";
import { createSession } from "../../src/session.js";
import { summarizeAuthnRequest } from "../../src/tools/har-tool.js";

describe("summarizeAuthnRequest", () => {
  it("masks query values in Destination and AssertionConsumerServiceURL", () => {
    const s = summarizeAuthnRequest(
      '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="https://idp.example.com/sso?u=SECRETTOK123" AssertionConsumerServiceURL="https://sp.example.com/acs?user=pat%40example.com"/>',
    );
    expect(s).toMatchObject({
      destination: "https://idp.example.com/sso?u=***",
      assertionConsumerServiceURL: "https://sp.example.com/acs?user=***",
    });
  });
});

const HAR_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../../fixtures/har");
const har = (n: string) => path.join(HAR_DIR, `${n}.har`);
const mk = () => createSession({ allowedRoots: null, env: {} });

function ok(r: Awaited<ReturnType<typeof executeTool>>): Record<string, any> {
  if (!r.success) throw new Error(r.error);
  return r.data as Record<string, any>;
}

describe("extract_from_har", () => {
  it("is registered with path and artifact_id inputs", () => {
    const def = TOOL_DEFINITIONS.find((t) => t.name === "extract_from_har");
    expect(Object.keys(def!.input_schema.properties!)).toEqual(["path", "artifact_id"]);
  });

  it("SAML POST: returns derived artifact ids usable by parse_saml_response and check_identity_values", async () => {
    const session = mk();
    const d = ok(await executeTool("extract_from_har", { path: har("saml-post") }, { session }));
    expect(d["found"]).toBe(3);
    expect(d["path"]).toBe(har("saml-post"));
    const [resp, req, resp2] = d["extracted"];
    expect(resp.type).toBe("saml_response");
    expect(resp.url).toBe("https://sp.example.com/saml/acs");
    expect(resp.timestamp).toMatch(/^2026-11-15T/);
    expect(resp.summary.issuer).toBe("http://www.okta.com/exkHARFAKE0000000");
    expect(resp.summary.assertions[0].nameId).toBe("p***@example.com");
    expect(req.summary).toMatchObject({
      kind: "AuthnRequest",
      issuer: "https://sp.example.com/saml/metadata",
      assertionConsumerServiceURL: "https://sp.example.com/saml/acs",
    });
    expect(resp2.summary.issuer).toMatch(/^https:\/\/sts\.windows\.net\//);
    const stored = session.getArtifact(resp.artifact_id)!;
    expect(stored.origin).toBe("derived");
    expect(stored.type).toBe("saml_response_xml");

    const parsed = ok(await executeTool("parse_saml_response", { artifact_id: resp.artifact_id }, { session }));
    expect(parsed["statusCode"]).toMatch(/Success$/);
    const idv = ok(
      await executeTool(
        "check_identity_values",
        { artifact_id: resp.artifact_id, expectedUser: "Patrizia.Exampleton@example.com" },
        { session },
      ),
    );
    expect(JSON.stringify(idv)).toMatch(/case/i);
  });

  it("SAML redirect: DEFLATE AuthnRequest summarized, query values masked", async () => {
    const d = ok(await executeTool("extract_from_har", { path: har("saml-redirect") }, { session: mk() }));
    expect(d["found"]).toBe(2);
    const [entra, ping] = d["extracted"];
    expect(entra).toMatchObject({ type: "saml_request", binding: "redirect", idp: "entra", source: "redirect_location" });
    expect(entra.url).toMatch(/\/saml2\?SAMLRequest=\*\*\*&RelayState=\*\*\*&SigAlg=http/);
    expect(entra.url).toContain("Signature=***");
    expect(ping).toMatchObject({ idp: "ping", status: 200 });
  });

  it("OIDC: id tokens decode with decode_jwt; codes and opaque tokens have no artifact", async () => {
    const session = mk();
    const d = ok(await executeTool("extract_from_har", { path: har("oidc-code-id-token") }, { session }));
    const types = d["extracted"].map((e: any) => [e.type, Boolean(e.artifact_id)]);
    expect(types).toEqual([
      ["oidc_id_token", true],
      ["oauth_authorization_code", false],
      ["oidc_id_token", true],
      ["oauth_authorization_code", false],
      ["oauth_access_token", true],
      ["oauth_access_token", false],
    ]);
    const google = d["extracted"][0];
    expect(google.summary.iss).toBe("https://accounts.google.com");
    expect(google.url).toBe("https://app.example.com/callback#code=***&id_token=***&state=***");
    const jwt = ok(await executeTool("decode_jwt", { artifact_id: google.artifact_id }, { session }));
    expect(jwt["payload"]["aud"]).toBe("1234-fake.apps.googleusercontent.com");
    const claims = ok(
      await executeTool(
        "validate_oidc_claims",
        { artifact_id: d["extracted"][2].artifact_id, expectedAudience: "11111111-aaaa-4bbb-8ccc-222222222222" },
        { session },
      ),
    );
    expect(JSON.stringify(claims)).toContain("aud");
  });

  it("errors: codes feed lookup_error_code; descriptions are masked", async () => {
    const session = mk();
    const d = ok(await executeTool("extract_from_har", { path: har("error-redirect") }, { session }));
    const [err, okta, entra, adfs] = d["extracted"];
    expect(err.type).toBe("oauth_error");
    expect(err.summary.code).toBe("access_denied");
    expect(err.summary.codes).toEqual(["AADSTS50105"]);
    expect(err.summary.hasDescription).toBe(true);
    expect(JSON.stringify(err)).not.toMatch(/Patrizia|Exampleton|p\*\*\*@/);
    expect(session.getArtifact(err.artifact_id)!.type).toBe("error_code");
    expect(okta).toMatchObject({ type: "idp_error_page", status: 403, idp: "okta", summary: { codes: ["E0000006"] } });
    expect(entra.summary.codes).toEqual(["AADSTS50011"]);
    expect(adfs).toMatchObject({ status: 500, idp: "adfs" });
    expect(adfs.url).toBe("https://adfs.example.com/adfs/ls/?wa=wsignin1.0&wtrealm=urn%3Aexample%3Asp");
    const look = ok(await executeTool("lookup_error_code", { code: err.summary.codes[0] }, { session }));
    expect(JSON.stringify(look)).toContain("AADSTS50105");
  });

  it("noise: nothing found, with what to capture", async () => {
    const d = ok(await executeTool("extract_from_har", { path: har("noise") }, { session: mk() }));
    expect(d["found"]).toBe(0);
    expect(d["entriesScanned"]).toBe(4);
    expect(d["message"]).toMatch(/No SAML or OIDC/);
    expect(d["whatToCapture"].join(" ")).toMatch(/Preserve log/);
  });

  it("accepts an artifact_id from load_artifact and records derivedFrom", async () => {
    const session = mk();
    const loaded = ok(await executeTool("load_artifact", { path: har("saml-post") }, { session }));
    const d = ok(await executeTool("extract_from_har", { artifact_id: loaded["artifact_id"] }, { session }));
    expect(d["source_artifact_id"]).toBe(loaded["artifact_id"]);
    expect(loaded["summary"]).toMatchObject({ kind: "har" });
    for (const [tool, extra] of [
      ["decode_saml_assertion", {}],
      ["parse_saml_response", {}],
      ["decode_jwt", {}],
      ["check_identity_values", { expectedUser: "x@example.com" }],
    ] as const) {
      const r = await executeTool(tool, { artifact_id: loaded["artifact_id"], ...extra }, { session });
      expect(r).toMatchObject({ success: false, error: expect.stringMatching(/extract_from_har/) });
    }
    expect(session.getArtifact(d["extracted"][0].artifact_id)!.derivedFrom).toBe(loaded["artifact_id"]);
  });

  it("input and file errors are clear and never echo content", async () => {
    const session = mk();
    const both = await executeTool("extract_from_har", { path: har("noise"), artifact_id: "art_x" }, { session });
    expect(both).toMatchObject({ success: false, error: expect.stringMatching(/exactly one/) });
    const none = await executeTool("extract_from_har", {}, { session });
    expect(none.success).toBe(false);
    const unknown = await executeTool("extract_from_har", { artifact_id: "art_nope" }, { session });
    expect(unknown).toMatchObject({ success: false, error: expect.stringMatching(/Unknown artifact_id/) });
    const notHarId = session.addArtifact("AADSTS50105").id;
    const notHar = await executeTool("extract_from_har", { artifact_id: notHarId }, { session });
    expect(notHar).toMatchObject({ success: false, error: expect.stringMatching(/not a HAR/) });
    const missing = await executeTool("extract_from_har", { path: "/nonexistent/x.har" }, { session });
    expect(missing).toMatchObject({ success: false, error: expect.stringMatching(/file not found/) });

    const dir = mkdtempSync(path.join(tmpdir(), "sso-har-bad-"));
    try {
      writeFileSync(path.join(dir, "bad.har"), '{"log":{"entries":[{"request":{"url":"https://x.example.com/?u=patrizia.exampleton@example.com"');
      const bad = await executeTool("extract_from_har", { path: path.join(dir, "bad.har") }, { session });
      expect(bad).toMatchObject({ success: false, error: expect.stringMatching(/not valid JSON/) });
      expect(JSON.stringify(bad)).not.toContain("patrizia");
      writeFileSync(path.join(dir, "nothar.har"), '{"hello":"world"}');
      const notHarFile = await executeTool("extract_from_har", { path: path.join(dir, "nothar.har") }, { session });
      expect(notHarFile).toMatchObject({ success: false, error: expect.stringMatching(/log\.entries/) });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
