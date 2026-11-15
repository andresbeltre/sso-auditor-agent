import { describe, it, expect } from "vitest";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { parseSamlXml } from "../../src/parsers/saml.js";
import { parseIdpMetadata, parseSpMetadata } from "../../src/parsers/metadata.js";
import { decodeJwt } from "../../src/parsers/jwt.js";
import { executeTool } from "../../src/tools/registry.js";
import { detectIdp, IDP_INFO } from "../../src/catalog/index.js";
import type { VendorIdp } from "../../src/catalog/types.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../../..");
const read = (idp: string, f: string) => readFileSync(join(ROOT, "fixtures", idp, f), "utf8");

const CASES: [VendorIdp, RegExp][] = [
  ["entra", /^https:\/\/login\.microsoftonline\.com\/[0-9a-f-]{36}\/v2\.0$/],
  ["okta", /^https:\/\/example\.okta\.com(\/oauth2\/default)?$/],
  ["google", /^https:\/\/accounts\.google\.com$/],
  ["adfs", /^https:\/\/adfs\.example\.com\/adfs$/],
  ["ping", /^https:\/\/auth\.pingone\.com\/[0-9a-f-]{36}\/as$/],
];

const EMAIL_RE = /[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})/gi;
const OK_DOMAIN = /(^|\.)example\.(com|org|net)$/i;

async function compare(idp: string, responseFile: string) {
  const resp = parseSamlXml(read(idp, responseFile));
  const idpMd = parseIdpMetadata(read(idp, "idp-metadata.xml"));
  const spMd = parseSpMetadata(read(idp, "sp-metadata.xml"));
  const a = resp.assertions[0]!;
  const result = await executeTool("compare_metadata", {
    idpEntityId: idpMd.entityId,
    spEntityId: spMd.entityId,
    assertionIssuer: resp.issuer,
    assertionAudience: a.conditions.audiences,
    assertionDestination: resp.destination,
    idpNameIdFormats: idpMd.nameIdFormats,
    spNameIdFormats: spMd.nameIdFormats,
    assertionNameIdFormat: a.subject.nameIdFormat,
    spAcsUrl: spMd.acsServices[0]?.location,
    spWantsSignedAssertions: spMd.wantAssertionsSigned,
    assertionIsSigned: a.isSigned,
  });
  expect(result.success).toBe(true);
  return (result as { data: { checks: { check: string; passed: boolean }[] } }).data.checks;
}

describe.each(CASES)("%s fixtures", (idp, issRe) => {
  it("SAML response parses cleanly with Success status", () => {
    const r = parseSamlXml(read(idp, "saml-response.xml"));
    expect(r.parseErrors).toEqual([]);
    expect(r.statusCode?.endsWith(":Success")).toBe(true);
  });

  it("compare_metadata passes every check", async () => {
    const checks = await compare(idp, "saml-response.xml");
    for (const needle of ["issuer", "audience", "destination"]) {
      expect(checks.some((c) => c.check.toLowerCase().includes(needle))).toBe(true);
    }
    expect(checks.filter((c) => !c.passed)).toEqual([]);
  });

  it("IdP metadata has a certificate and SSO URL", () => {
    const md = parseIdpMetadata(read(idp, "idp-metadata.xml"));
    expect(md.parseErrors).toEqual([]);
    expect(md.certificates.length).toBeGreaterThanOrEqual(1);
    expect(md.ssoServices[0]?.location).toBeTruthy();
  });

  it("id token decodes with the expected issuer", () => {
    const t = decodeJwt(read(idp, "id-token.jwt"));
    expect(t.decodeError).toBeNull();
    expect(t.payload.iss).toMatch(issRe);
  });

  it("detectIdp recognises the SSO URL", () => {
    const md = parseIdpMetadata(read(idp, "idp-metadata.xml"));
    expect(detectIdp({ url: md.ssoServices[0]!.location })?.idp).toBe(idp);
  });

  it("every IDP_INFO fixture path exists", () => {
    expect(IDP_INFO[idp].fixtures.length).toBeGreaterThan(0);
    for (const f of IDP_INFO[idp].fixtures) expect(existsSync(join(ROOT, f)), f).toBe(true);
  });

  it("contains only example.com/org/net email domains", () => {
    const dir = join(ROOT, "fixtures", idp);
    const texts = readdirSync(dir).map((f) => {
      const raw = readFileSync(join(dir, f), "utf8");
      return f.endsWith(".jwt")
        ? Buffer.from(raw.trim().split(".")[1]!, "base64url").toString("utf8")
        : raw;
    });
    for (const text of texts) {
      for (const m of text.matchAll(EMAIL_RE)) expect(m[1], m[0]).toMatch(OK_DOMAIN);
    }
  });
});

describe.each(["entra", "okta"])("%s audience-mismatch variant", (idp) => {
  it("fails the audience check", async () => {
    const checks = await compare(idp, "saml-response-audience-mismatch.xml");
    const aud = checks.find((c) => c.check.toLowerCase().includes("audience"));
    expect(aud?.passed).toBe(false);
    expect(checks.filter((c) => c !== aud && !c.passed)).toEqual([]);
  });
});
