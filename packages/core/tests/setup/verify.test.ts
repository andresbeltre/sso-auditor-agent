import { describe, it, expect } from "vitest";
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from "fs";
import { resolve, join } from "path";
import { tmpdir } from "os";
import {
  verifySaml, verifyOidc, parseIdpMetadata, parseSpMetadata, parseSamlXml, decodeJwt, executeTool, createSession,
} from "../../src/index.js";
import type { VerificationResult } from "../../src/index.js";

const ROOT = resolve(__dirname, "../../../..");
const fx = (p: string) => resolve(ROOT, "fixtures", p);
const read = (p: string) => readFileSync(fx(p), "utf-8");

const ENTITY = "https://app.example.com";
const ACS = "https://app.example.com/saml/acs";
const byId = (r: VerificationResult, id: string) => r.checks.find((c) => c.id === id);

describe("verifySaml", () => {
  const idpMetadata = parseIdpMetadata(read("okta/idp-metadata.xml"));
  const spMetadata = parseSpMetadata(read("okta/sp-metadata.xml"));

  it("is ready-to-test with only metadata, and working with a good response", () => {
    const pre = verifySaml({ expectedSpEntityId: ENTITY, expectedAcsUrl: ACS, idpMetadata, spMetadata });
    expect(pre.stage).toBe("pre-login");
    expect(pre.verdict).toBe("ready-to-test");
    const post = verifySaml({ expectedSpEntityId: ENTITY, expectedAcsUrl: ACS, idpMetadata, spMetadata, response: parseSamlXml(read("okta/saml-response.xml")) });
    expect(post.stage).toBe("post-login");
    expect(post.verdict).toBe("working");
    expect(post.counts.fail).toBe(0);
  });
  it("fails a trailing-slash audience and says it is a near miss", () => {
    const r = verifySaml({ expectedSpEntityId: ENTITY, idpMetadata, response: parseSamlXml(read("okta/saml-response-audience-mismatch.xml")) });
    expect(r.verdict).toBe("broken");
    const c = byId(r, "response-audience")!;
    expect(c.status).toBe("fail");
    expect(c.detail).toMatch(/trailing slash/);
    expect(c.fixSide).toBe("idp");
  });
  it("fails when the app's ACS URL is not where the response goes", () => {
    const r = verifySaml({ expectedAcsUrl: "https://app.example.com/other", response: parseSamlXml(read("okta/saml-response.xml")) });
    expect(r.checks.some((c) => c.status === "fail" && /Destination|Recipient/.test(c.title))).toBe(true);
  });
  it("fails a disagreeing SP entity ID", () => {
    const r = verifySaml({ expectedSpEntityId: "https://other.example.com", spMetadata });
    expect(byId(r, "sp-entity-id")?.status).toBe("fail");
  });
  it("fails an expired certificate and warns before expiry", () => {
    const cert = verifySaml({ idpMetadata }).checks.find((c) => c.id.startsWith("idp-signing-cert"))!;
    const to = new Date(cert.detail.match(/to (\d{4}-\d{2}-\d{2})/)![1]!);
    const later = verifySaml({ idpMetadata, now: new Date(to.getTime() + 2 * 86400000) });
    expect(later.checks.find((c) => c.id.startsWith("idp-signing-cert"))?.status).toBe("fail");
    const soon = verifySaml({ idpMetadata, now: new Date(to.getTime() - 10 * 86400000) });
    expect(soon.checks.find((c) => c.id.startsWith("idp-signing-cert"))?.status).toBe("warn");
  });
  it("fails a wrong NameID format and an issuer from another IdP", () => {
    const r = verifySaml({
      idpMetadata: parseIdpMetadata(read("entra/idp-metadata.xml")),
      expectedNameIdFormat: "persistent",
      response: parseSamlXml(read("okta/saml-response.xml")),
    });
    expect(byId(r, "response-issuer")?.status).toBe("fail");
    expect(byId(r, "response-nameid")?.status).toBe("fail");
  });
  it("fails a non-Success status", () => {
    const xml = read("okta/saml-response.xml").replace(/status:Success/, "status:Responder");
    expect(byId(verifySaml({ response: parseSamlXml(xml) }), "response-status")?.status).toBe("fail");
  });
  it("warns on a validity window longer than a day", () => {
    const xml = read("okta/saml-response.xml");
    const r = verifySaml({ response: parseSamlXml(xml) });
    const c = byId(r, "response-validity")!;
    const nb = xml.match(/NotBefore="([^"]+)"/)![1]!;
    const noa = xml.match(/NotOnOrAfter="([^"]+)"/)![1]!;
    const long = (Date.parse(noa) - Date.parse(nb)) / 60000 > 24 * 60;
    expect(c.status).toBe(long ? "warn" : "pass");
    const short = xml.replace(/NotOnOrAfter="[^"]+"/g, `NotOnOrAfter="${new Date(Date.parse(nb) + 5 * 60000).toISOString()}"`);
    expect(byId(verifySaml({ response: parseSamlXml(short) }), "response-validity")?.status).toBe("pass");
  });
  it("is incomplete with nothing to check", () => {
    expect(verifySaml({}).verdict).toBe("incomplete");
  });
});

describe("verifyOidc", () => {
  const token = decodeJwt(read("okta/id-token.jwt"));
  const discovery = {
    issuer: "https://example.okta.com/oauth2/default",
    authorization_endpoint: "https://example.okta.com/oauth2/default/v1/authorize",
    token_endpoint: "https://example.okta.com/oauth2/default/v1/token",
    jwks_uri: "https://example.okta.com/oauth2/default/v1/keys",
    response_types_supported: ["code", "id_token"],
    id_token_signing_alg_values_supported: ["RS256"],
  };
  it("is working with matching discovery, client ID and token", () => {
    const r = verifyOidc({ idp: "okta", clientId: "0oa4fakeclient7TestAB5d7", discovery, idToken: token });
    expect(r.verdict).toBe("working");
    expect(r.counts.fail).toBe(0);
  });
  it("fails the wrong client ID and issuer", () => {
    const r = verifyOidc({ clientId: "other", expectedIssuer: "https://example.okta.com", idToken: token, discovery });
    expect(byId(r, "token-audience")?.status).toBe("fail");
    expect(byId(r, "token-issuer")?.status).toBe("fail");
    expect(byId(r, "discovery-issuer")?.status).toBe("fail");
  });
  it("fails an http endpoint and an unsigned token", () => {
    const unsigned = `${Buffer.from('{"alg":"none"}').toString("base64url")}.${read("okta/id-token.jwt").split(".")[1]}.`;
    const r = verifyOidc({ discovery: { ...discovery, token_endpoint: "http://x/token" }, idToken: decodeJwt(unsigned) });
    expect(byId(r, "discovery-token_endpoint")?.status).toBe("fail");
    expect(byId(r, "token-alg")?.status).toBe("fail");
  });
  it("warns on an Entra issuer of the wrong shape", () => {
    const r = verifyOidc({ idp: "entra", discovery: { ...discovery, issuer: "https://sts.windows.net/abc/" } });
    expect(byId(r, "discovery-issuer-shape")?.status).toBe("warn");
  });
});

describe("verify_integration tool", () => {
  const session = () => createSession({ allowedRoots: null, env: {} });
  it("reads files by path and returns their artifact ids", async () => {
    const r = await executeTool("verify_integration", {
      protocol: "saml",
      sp_entity_id: ENTITY,
      acs_url: ACS,
      idp_metadata_path: fx("okta/idp-metadata.xml"),
      saml_response_path: fx("okta/saml-response.xml"),
    }, { session: session() });
    expect(r.success).toBe(true);
    const d = (r as any).data;
    expect(d.verdict).toBe("working");
    expect(d.idp_metadata_artifact_id).toMatch(/.+/);
  });
  it("accepts a base64 SAML response and a discovery JSON file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sso-verify-"));
    try {
      writeFileSync(join(dir, "resp.b64"), Buffer.from(read("okta/saml-response.xml")).toString("base64"));
      const s = await executeTool("verify_integration", { protocol: "saml", sp_entity_id: ENTITY, saml_response_path: join(dir, "resp.b64") }, { session: session() });
      expect((s as any).data.verdict).toBe("working");
      writeFileSync(join(dir, "disc.json"), '{"issuer":"https://example.okta.com/oauth2/default","authorization_endpoint":"https://a","token_endpoint":"https://t","jwks_uri":"https://k"}');
      const o = await executeTool("verify_integration", { protocol: "oidc", discovery_path: join(dir, "disc.json"), id_token_path: fx("okta/id-token.jwt"), client_id: "0oa4fakeclient7TestAB5d7" }, { session: session() });
      expect((o as any).data.verdict).toBe("working");
      writeFileSync(join(dir, "bad.json"), "not json");
      const bad = await executeTool("verify_integration", { protocol: "oidc", discovery_path: join(dir, "bad.json") }, { session: session() });
      expect(bad.success).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  it("refuses artifacts of the other protocol", async () => {
    const r = await executeTool("verify_integration", { protocol: "oidc", idp_metadata_path: fx("okta/idp-metadata.xml") }, { session: session() });
    expect(r.success).toBe(false);
  });
  it("never echoes the NameID or token subject", async () => {
    const r = await executeTool("verify_integration", {
      protocol: "oidc", id_token_path: fx("okta/id-token.jwt"), client_id: "0oa4fakeclient7TestAB5d7",
    }, { session: session() });
    const json = JSON.stringify(r);
    expect(json).not.toContain("samuel.okafor");
    expect(json).not.toContain("00u4fakeuser7TestAB5d7");
  });
});
