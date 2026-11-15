import { describe, it, expect } from "vitest";
import { readFileSync } from "fs";
import { resolve, dirname } from "path";
import { fileURLToPath } from "url";
import { parseIdpMetadata, parseSpMetadata } from "../../src/parsers/metadata.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const fixture = (name: string) =>
  readFileSync(resolve(__dirname, "../../../../fixtures", name), "utf-8");

describe("parseIdpMetadata", () => {
  const result = parseIdpMetadata(fixture("idp-metadata.xml"));

  it("parses without errors", () => {
    expect(result.parseErrors).toHaveLength(0);
  });

  it("extracts entityId", () => {
    expect(result.entityId).toBe(
      "https://dev-123456.okta.com/app/exk1abc/sso/saml/metadata"
    );
  });

  it("extracts SSO service endpoints", () => {
    expect(result.ssoServices.length).toBeGreaterThanOrEqual(2);
    const bindings = result.ssoServices.map((s) => s.binding);
    expect(bindings).toContain("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST");
    expect(bindings).toContain("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect");
  });

  it("extracts SLO service endpoint", () => {
    expect(result.sloServices.length).toBeGreaterThanOrEqual(1);
  });

  it("extracts NameID formats", () => {
    expect(result.nameIdFormats).toContain(
      "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
    );
  });

  it("extracts signing certificate", () => {
    expect(result.signingCertificates.length).toBeGreaterThanOrEqual(1);
    // Cert is extracted and whitespace-stripped; starts with valid base64 chars
    expect(result.signingCertificates[0]).toMatch(/^[A-Za-z0-9+/]/);
    expect(result.signingCertificates[0]!.length).toBeGreaterThan(20);
  });
});

describe("parseSpMetadata", () => {
  const result = parseSpMetadata(fixture("sp-metadata.xml"));

  it("parses without errors", () => {
    expect(result.parseErrors).toHaveLength(0);
  });

  it("extracts entityId", () => {
    expect(result.entityId).toBe("https://my-app.example.com");
  });

  it("extracts ACS endpoint", () => {
    expect(result.acsServices.length).toBeGreaterThanOrEqual(1);
    expect(result.acsServices[0]!.location).toBe(
      "https://my-app.example.com/saml/acs"
    );
  });

  it("reports wantAssertionsSigned correctly", () => {
    expect(result.wantAssertionsSigned).toBe(true);
  });

  it("reports authnRequestsSigned correctly", () => {
    expect(result.authnRequestsSigned).toBe(true);
  });

  it("extracts NameID formats", () => {
    expect(result.nameIdFormats).toContain(
      "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
    );
  });

  it("extracts required attributes", () => {
    const required = result.requiredAttributes.filter((a) => a.isRequired);
    const names = required.map((a) => a.friendlyName);
    expect(names).toContain("email");
    expect(names).toContain("firstName");
    expect(names).toContain("lastName");
  });
});

describe("parseIdpMetadata — error handling", () => {
  it("returns error for completely invalid XML", () => {
    const result = parseIdpMetadata("this is not xml at all");
    expect(result.parseErrors.length).toBeGreaterThan(0);
  });

  it("returns error when IDPSSODescriptor is missing", () => {
    const result = parseIdpMetadata(
      `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
        <md:SPSSODescriptor/>
      </md:EntityDescriptor>`
    );
    expect(result.parseErrors.some((e) => e.includes("IDPSSODescriptor"))).toBe(true);
  });
});
