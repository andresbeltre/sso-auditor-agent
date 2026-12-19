import { describe, it, expect } from "vitest";
import path, { join } from "node:path";
import { fileURLToPath } from "node:url";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { executeTool, TOOL_NAMES } from "../src/tools/registry.js";
import { createSession } from "../src/session.js";

const FIXTURE = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "fixtures/privacy/saml-response-personal.xml",
);
const XML = readFileSync(FIXTURE, "utf-8");
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
const SIG = "c2lnbmF0dXJlLXZhbHVlLXNlY3JldA";
const JWT = `${b64({ alg: "RS256", typ: "JWT" })}.${b64({
  iss: "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
  aud: "api://app",
  sub: "00u1abcd",
  email: "Jane.Doe@contoso.com",
  name: "Jane Doeberg",
  groups: ["Finance-Admins"],
  exp: 1900000000,
})}.${SIG}`;
const JWT2 = `${b64({ alg: "RS256", typ: "JWT" })}.${b64({
  iss: "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
  aud: "api://app",
  Email: "Ruth.Kellerman@contoso.com",
  given_Name: "Ruthann",
  displayName: "Ruthann Kellerman",
  onprem_sid: "S-1-5-21-1111-2222-3333-4444",
  employee_id: "EMP-778899",
  exp: 1900000000,
})}.${SIG}`;
const SECRETS = [
  '"Jane"', "Ruth.Kellerman", "Ruthann", "Kellerman", "S-1-5-21-1111-2222-3333-4444", "EMP-778899",
  "rt_9f8e7d6c5b4a3f2e1d0c9b8a", "_sessidx_SECRET42", "SigValueXYZ987",
  "Jane.Doe", "jane.doe", "Jane Doeberg", "Doeberg", "Finance-Admins", "VPN Users",
  "GlobalReader", "203.0.113.42", "415 555 0134", "SIGVALUEzzz123", "00u1abcd",
  "sess-cookie-value", "Bearer eyJ", JWT, SIG, "john_smith", "E1234567",
];
// Fake credentials and personal values planted in fixtures/har/ (scripts/gen-har-fixtures.mjs).
const HAR_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../fixtures/har");
const HAR_FILES = ["saml-post", "saml-redirect", "oidc-code-id-token", "error-redirect", "noise"].map((n) =>
  join(HAR_DIR, `${n}.har`),
);
const HAR_CREDENTIALS = [
  "HARCOOKIE", "HARBEARER", "HARPASS", "HARREFRESH", "HAROPAQUE", "HARCODE", "HARVERIFIER", "HARSECRET",
  "HARSTATE", "HARRELAY", "HARSIGVALUE", "SEFSU0lHVkFMVUUteno5", "HARBODY", "HARSESSIONIDX",
  "HARSESSIONSTATE", "api.example.net", "cdn.example.net", "/api/login",
];
const HAR_PERSONAL = ["patrizia", "Patrizia", "Exampleton", "HAR-Finance-Team", "HARSUB", "33333333-dddd"];
SECRETS.push(...HAR_CREDENTIALS, ...HAR_PERSONAL);
// The nonce is a claim decode_jwt shows (needed for nonce-mismatch checks); extract_from_har must not
// echo it from the authorize URL.
const HAR_URL_ONLY = ["HARNONCE"];

const TENANT = "11111111-2222-3333-4444-555555555555";
const ISSUER = "https://dev-123456.okta.com/app/exk1abc/sso/saml/metadata";
const FREE = "User Jane.Doe@contoso.com from 203.0.113.42 failed";

function assertClean(label: string, value: unknown): string {
  const json = JSON.stringify(value);
  for (const s of SECRETS) {
    if (json.includes(s)) throw new Error(`${label} leaked ${JSON.stringify(s)}: ${json.slice(0, 600)}`);
  }
  return json;
}

describe("privacy leak test", () => {
  it("no tool result or error contains a secret", async () => {
    const session = createSession({ allowedRoots: null, env: {} });
    const called = new Set<string>();
    const outputs: string[] = [];
    const failures: string[] = [];
    const call = async (name: string, input: Record<string, unknown>) => {
      called.add(name);
      const r = await executeTool(name, input, { session });
      outputs.push(assertClean(`${name} ${JSON.stringify(Object.keys(input))}`, r));
      if (!r.success) failures.push(`${name}: ${r.error}`);
      return r;
    };

    const loaded = await call("load_artifact", { path: FIXTURE });
    const id = (loaded as any).data.artifact_id as string;
    const jwtLoaded = session.addArtifact(JWT);
    const b64Xml = session.addArtifact(Buffer.from(XML).toString("base64"));

    for (const src of [{ artifact_id: id }, { path: FIXTURE }]) {
      await call("parse_saml_response", src);
      await call("check_identity_values", {
        ...src,
        expectedUser: "jane.doe@contoso.com",
        expectedGroups: ["Finance-Admins", "Payroll"],
      });
    }
    await call("parse_saml_response", { xml: XML });
    await call("check_identity_values", { content: XML, expectedUser: "jane.doe@contoso.com" });
    await call("decode_saml_assertion", { artifact_id: b64Xml.id });
    await call("decode_saml_assertion", { base64: Buffer.from(XML).toString("base64") });
    await call("load_artifact", { path: "/nonexistent/Jane.Doe@contoso.com.xml" });

    // C1: single-line files must not be echoed by load_artifact.
    const tmpDir = mkdtempSync(join(tmpdir(), "sso-leak-"));
    try {
      for (const [f, text] of [
        ["name.txt", "Jane Doeberg"],
        ["tok.txt", "rt_9f8e7d6c5b4a3f2e1d0c9b8a"],
        ["snake.txt", "john_smith"],
        ["code-and-name.txt", "AADSTS50105 john_smith"],
        ["employee.txt", "E1234567"],
      ] as const) {
        writeFileSync(join(tmpDir, f), text);
        await call("load_artifact", { path: join(tmpDir, f) });
      }
      writeFileSync(join(tmpDir, "code.txt"), "AADSTS50105");
      const codeRes = await call("load_artifact", { path: join(tmpDir, "code.txt") });
      expect(JSON.stringify(codeRes)).toContain("AADSTS50105");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }

    // I1: claim-name variants.
    const jwt2Loaded = session.addArtifact(JWT2);
    await call("decode_jwt", { artifact_id: jwt2Loaded.id });
    await call("decode_jwt", { token: JWT2 });
    await call("load_artifact", { path: FIXTURE });

    for (const src of [{ artifact_id: jwtLoaded.id }, { token: JWT }]) {
      await call("decode_jwt", src);
    }
    await call("validate_oidc_claims", {
      artifact_id: jwtLoaded.id,
      expectedIssuer: "Jane.Doe@contoso.com",
      expectedAudience: "Jane.Doe",
    });
    await call("validate_oidc_claims", {
      payload: { sub: "00u1abcd", email: "Jane.Doe@contoso.com", iss: "x", aud: "y", exp: 1 },
    });
    await call("check_identity_values", { artifact_id: jwtLoaded.id, expectedUser: "jane.doe@contoso.com" });
    await call("check_identity_values", {
      content: JWT,
      expectedUser: "jane.doe@contoso.com",
      expectedGroups: ["Finance-Admins"],
    });

    await call("validate_saml_conditions", { notBefore: FREE, notOnOrAfter: FREE });
    await call("lookup_error_code", { code: FREE });
    await call("triage_error", {
      error_code: "AADSTS50105",
      message_text: FREE,
      url: "https://login.microsoftonline.com/Jane.Doe@contoso.com",
      correlation_id: "Jane.Doe@contoso.com",
      timestamp: FREE,
    });
    await call("triage_error", { message_text: FREE });
    await call("collect_evidence_instructions", { idp: "entra", browser: "chrome" });
    await call("compare_metadata", {
      idpEntityId: FREE,
      spEntityId: "Jane.Doe@contoso.com",
      assertionIssuer: FREE,
      assertionAudience: ["Jane.Doe@contoso.com"],
      assertionDestination: FREE,
      assertionNameIdFormat: FREE,
      spAcsUrl: FREE,
    });
    await call("generate_diagnosis_report", {
      summary: FREE,
      protocol: "saml",
      issues: [{ severity: "HIGH", title: FREE, detail: FREE, affectedSystem: "idp", remediation: [FREE] }],
    });
    await call("plan_integration", {
      idp: "okta",
      protocol: "saml",
      app_name: FREE,
      sp_entity_id: "Jane.Doe@contoso.com",
      acs_url: FREE,
      attributes: [FREE, "Jane.Doe@contoso.com"],
    });
    await call("plan_integration", { idp: "entra", protocol: "saml", app_name: "App", sp_metadata_path: FIXTURE });
    await call("verify_integration", {
      protocol: "saml",
      sp_entity_id: "Jane.Doe@contoso.com",
      acs_url: FREE,
      name_id_format: FREE,
      saml_response_path: FIXTURE,
    });
    await call("verify_integration", { protocol: "oidc", client_id: "Jane.Doe", issuer: FREE, id_token_artifact_id: jwtLoaded.id });
    await call("parse_idp_metadata", { xml: `<EntityDescriptor><IDPSSODescriptor/>${FREE}</EntityDescriptor>` });
    await call("parse_sp_metadata", { xml: `<EntityDescriptor><SPSSODescriptor/>${FREE}</EntityDescriptor>` });

    // HAR extraction, then every downstream tool on the returned ids.
    for (const file of HAR_FILES) {
      const r = await call("extract_from_har", { path: file });
      for (const v of HAR_URL_ONLY) expect(JSON.stringify(r)).not.toContain(v);
      for (const e of ((r as any).data?.extracted ?? []) as { artifact_id?: string; type: string }[]) {
        if (!e.artifact_id) continue;
        if (e.type === "saml_response") {
          await call("parse_saml_response", { artifact_id: e.artifact_id });
          await call("check_identity_values", { artifact_id: e.artifact_id, expectedUser: "patrizia.exampleton@example.com" });
        } else if (e.type === "saml_request") {
          await call("parse_saml_response", { artifact_id: e.artifact_id });
        } else if (e.type === "oidc_id_token" || e.type === "oauth_access_token") {
          await call("decode_jwt", { artifact_id: e.artifact_id });
          await call("validate_oidc_claims", { artifact_id: e.artifact_id });
        }
      }
    }
    const harLoaded = await call("load_artifact", { path: HAR_FILES[2]! });
    await call("extract_from_har", { artifact_id: (harLoaded as any).data.artifact_id });

    assertClean(
      "masker.deep headers",
      session.masker.deep({ headers: { Cookie: "sess-cookie-value", Authorization: "Bearer eyJabc" } }),
    );

    expect(new Set(called)).toEqual(new Set(TOOL_NAMES));
    // Errors pass the leak check trivially, so only the deliberately failing calls may fail.
    expect(failures).toHaveLength(1);
    expect(failures[0]).toMatch(/^load_artifact:/);

    const all = outputs.join("\n");
    expect(all).toContain(TENANT);
    expect(all).toContain(ISSUER);
    expect(all).toContain("http://schemas.xmlsoap.org/claims/groups");
  });

  it("masking off: HAR credentials, unrelated requests and bodies still never appear", async () => {
    const session = createSession({ mask: false, allowedRoots: null, env: {} });
    for (const file of HAR_FILES) {
      const r = await executeTool("extract_from_har", { path: file }, { session });
      expect(r.success).toBe(true);
      const json = JSON.stringify(r);
      for (const s of [...HAR_CREDENTIALS, ...HAR_URL_ONLY]) {
        if (json.includes(s)) throw new Error(`${file} leaked ${s} with masking off`);
      }
    }
  });

  it("masking off still removes signature values and session indexes", async () => {
    const session = createSession({ mask: false, allowedRoots: null, env: {} });
    const xml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature><ds:SignatureValue>SigValueXYZ987</ds:SignatureValue></ds:Signature><saml:Assertion><saml:AuthnStatement SessionIndex="_sessidx_SECRET42"/></saml:Assertion></samlp:Response>`;
    const r = await executeTool(
      "decode_saml_assertion",
      { base64: Buffer.from(xml).toString("base64") },
      { session },
    );
    expect(r.success).toBe(true);
    const json = JSON.stringify(r);
    expect(json).not.toContain("SigValueXYZ987");
    expect(json).not.toContain("_sessidx_SECRET42");
  });

  it("unmask restores local values", async () => {
    const session = createSession({ allowedRoots: null, env: {} });
    const r = await executeTool("parse_saml_response", { path: FIXTURE }, { session });
    const local = session.unmask(JSON.stringify(r));
    expect(local).toContain("jane.doe@contoso.com");
    expect(local).toContain("Finance-Admins");
  });
});
