import { describe, it, expect } from "vitest";
import { readFileSync } from "fs";
import { resolve, dirname } from "path";
import { fileURLToPath } from "url";
import { parseSamlXml, decodeBase64Saml } from "../../src/parsers/saml.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const fixture = (name: string) =>
  readFileSync(resolve(__dirname, "../../../../fixtures", name), "utf-8");

describe("parseSamlXml — valid response", () => {
  const result = parseSamlXml(fixture("saml-response-valid.xml"));

  it("parses without errors", () => {
    expect(result.parseErrors).toHaveLength(0);
  });

  it("detects response type", () => {
    expect(result.type).toBe("response");
  });

  it("extracts status code", () => {
    expect(result.statusCode).toBe("urn:oasis:names:tc:SAML:2.0:status:Success");
  });

  it("extracts destination", () => {
    expect(result.destination).toBe("https://my-app.example.com/saml/acs");
  });

  it("parses one assertion", () => {
    expect(result.assertions).toHaveLength(1);
  });

  it("extracts NameID and format", () => {
    const subject = result.assertions[0]!.subject;
    expect(subject.nameId).toContain("john.doe@contoso.com");
    expect(subject.nameIdFormat).toContain("emailAddress");
  });

  it("extracts conditions timestamps", () => {
    const conds = result.assertions[0]!.conditions;
    expect(conds.notBefore).toBe("2026-03-07T09:59:50Z");
    expect(conds.notOnOrAfter).toBe("2030-03-07T10:05:00Z");
  });

  it("extracts audience", () => {
    const audiences = result.assertions[0]!.conditions.audiences;
    expect(audiences).toContain("https://my-app.example.com");
  });

  it("extracts user attributes", () => {
    const attrs = result.assertions[0]!.attributes;
    const emailKey = Object.keys(attrs).find((k) => k.includes("emailaddress"))!;
    expect(attrs[emailKey]).toContain("john.doe@contoso.com");
  });

  it("extracts multi-value attributes", () => {
    const attrs = result.assertions[0]!.attributes;
    const groupKey = Object.keys(attrs).find((k) => k.includes("groups"))!;
    expect(attrs[groupKey]).toHaveLength(2);
  });
});

describe("parseSamlXml — expired response", () => {
  const result = parseSamlXml(fixture("saml-response-expired.xml"));

  it("parses without errors", () => {
    expect(result.parseErrors).toHaveLength(0);
  });

  it("exposes past NotOnOrAfter for validator to catch", () => {
    const conds = result.assertions[0]!.conditions;
    const expiry = new Date(conds.notOnOrAfter!);
    expect(expiry < new Date()).toBe(true);
  });
});

describe("parseSamlXml — broken response", () => {
  const result = parseSamlXml(fixture("saml-response-broken.xml"));

  it("parses without errors (structural issues, not parse errors)", () => {
    expect(result.parseErrors).toHaveLength(0);
  });

  it("exposes wrong NameID format", () => {
    const format = result.assertions[0]!.subject.nameIdFormat;
    expect(format).toContain("transient");
  });

  it("exposes wrong audience", () => {
    const audiences = result.assertions[0]!.conditions.audiences;
    expect(audiences).toContain("https://staging.my-app.example.com");
    expect(audiences).not.toContain("https://my-app.example.com");
  });

  it("detects unsigned assertion", () => {
    expect(result.assertions[0]!.isSigned).toBe(false);
  });
});

describe("decodeBase64Saml", () => {
  it("decodes base64 SAML back to XML", () => {
    const xml = fixture("saml-response-valid.xml");
    const encoded = Buffer.from(xml).toString("base64");
    const decoded = decodeBase64Saml(encoded);
    expect(decoded).toContain("<samlp:Response");
  });

  it("handles whitespace in base64 (as sent in HTTP POST forms)", () => {
    const xml = "<samlp:Response/>";
    const encoded = Buffer.from(xml).toString("base64").replace(/(.{64})/g, "$1\n");
    expect(decodeBase64Saml(encoded)).toBe(xml);
  });
});
