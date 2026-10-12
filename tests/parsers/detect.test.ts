import { describe, it, expect } from "vitest";
import { detectInputType } from "../../src/parsers/detect.js";

const SAML_RESPONSE_XML = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
  <saml:Issuer>https://idp.example.com</saml:Issuer>
</samlp:Response>`;

const IDP_METADATA_XML = `<md:EntityDescriptor>
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>
</md:EntityDescriptor>`;

const SP_METADATA_XML = `<md:EntityDescriptor>
  <md:SPSSODescriptor/>
</md:EntityDescriptor>`;

// Minimal valid HS256 JWT (header.payload.sig — fake but structurally correct)
const JWT =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" +
  ".eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIiwic3ViIjoiMTIzIn0" +
  ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

const B64_SAML = Buffer.from(SAML_RESPONSE_XML).toString("base64");

describe("detectInputType", () => {
  it("detects JWT tokens", () => {
    expect(detectInputType(JWT)).toBe("jwt_token");
  });

  it("detects SAML response XML", () => {
    expect(detectInputType(SAML_RESPONSE_XML)).toBe("saml_response_xml");
  });

  it("detects IdP metadata XML", () => {
    expect(detectInputType(IDP_METADATA_XML)).toBe("idp_metadata_xml");
  });

  it("detects SP metadata XML", () => {
    expect(detectInputType(SP_METADATA_XML)).toBe("sp_metadata_xml");
  });

  it("detects base64-encoded SAML", () => {
    expect(detectInputType(B64_SAML)).toBe("saml_assertion_b64");
  });

  it("detects short error codes", () => {
    expect(detectInputType("AADSTS50105")).toBe("error_code");
    expect(detectInputType("saml_error_invalid_audience")).toBe("error_code");
  });

  it("trims whitespace before detecting", () => {
    expect(detectInputType(`\n  ${JWT}  \n`)).toBe("jwt_token");
  });
});
