import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { Masker, classifyAttribute } from "../src/masking/masker.js";
import { maskSamlParsed, maskDecodedJwt, maskSamlXmlText } from "../src/masking/shapes.js";
import { parseSamlXml } from "../src/parsers/saml.js";
import { decodeJwt } from "../src/parsers/jwt.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const fixture = (name: string) =>
  readFileSync(resolve(__dirname, "../../../fixtures", name), "utf-8");

describe("Masker", () => {
  it("masks email local parts and keeps the domain", () => {
    expect(new Masker({ enabled: true }).email("Jane.Doe@contoso.com")).toBe("J***@contoso.com");
  });

  it("group hashes are stable within a session and differ across sessions", () => {
    const m = new Masker({ enabled: true });
    const a = m.token("group", "Finance-Admins");
    expect(a).toBe(m.token("group", "Finance-Admins"));
    expect(a).toMatch(/^group_[0-9a-f]{8}$/);
    expect(new Masker({ enabled: true }).token("group", "Finance-Admins")).not.toBe(a);
  });

  it("text() masks emails, IPv4, IPv6 and +phones", () => {
    const m = new Masker({ enabled: true });
    const out = m.text("user bob@x.io from 203.0.113.42 / 2001:db8::1 call +1 415 555 0134");
    for (const s of ["bob@", "203.0.113.42", "2001:db8::1", "415 555 0134"]) {
      expect(out).not.toContain(s);
    }
  });

  it("does not mask OIDs or timestamps", () => {
    const s = "urn:oid:2.5.4.42 at 2026-03-07T10:00:00Z";
    expect(new Masker({ enabled: true }).text(s)).toBe(s);
  });

  it("redacts any raw value it has masked before", () => {
    const m = new Masker({ enabled: true });
    m.token("person", "Jane Doe");
    expect(m.text("Hello Jane Doe!")).not.toContain("Jane Doe");
  });

  it("deep() replaces always-removed keys even when disabled", () => {
    const m = new Masker({ enabled: false });
    expect(
      m.deep({ headers: { Authorization: "Bearer abc", Cookie: "s=1" }, password: "pw", keep: "x" }),
    ).toEqual({
      headers: { Authorization: "[removed]", Cookie: "[removed]" },
      password: "[removed]",
      keep: "x",
    });
  });

  it("disabled masker returns raw values", () => {
    const m = new Masker({ enabled: false });
    expect(m.email("a@b.com")).toBe("a@b.com");
    expect(m.token("group", "g")).toBe("g");
    expect(m.text("a@b.com")).toBe("a@b.com");
  });

  it("unmask and resolve round-trip", () => {
    const m = new Masker({ enabled: true });
    expect(m.unmask("see " + m.email("Jane.Doe@contoso.com"))).toContain("Jane.Doe@contoso.com");
    const g = m.token("group", "Finance-Admins");
    expect(m.resolve(g)).toEqual({ value: "Finance-Admins", ambiguous: false });
    m.email("jane@x.com");
    m.email("john@x.com");
    expect(m.resolve("j***@x.com").ambiguous).toBe(true);
    expect(m.resolve("nothing")).toEqual({ value: "nothing", ambiguous: false });
  });

  it("identifier uses email form for emails and user_ token otherwise; trims for hashing", () => {
    const m = new Masker({ enabled: true });
    expect(m.identifier("bob@x.com")).toBe("b***@x.com");
    const t = m.identifier("_abc123");
    expect(t).toMatch(/^user_[0-9a-f]{8}$/);
    expect(m.identifier("  _abc123\n")).toBe(t);
  });
});

describe("classifyAttribute", () => {
  it.each([
    ["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", "email"],
    ["http://schemas.microsoft.com/ws/2008/06/identity/claims/groups", "group"],
    ["http://schemas.microsoft.com/identity/claims/tenantid", "keep"],
    ["urn:oid:2.5.4.42", "person"],
    ["urn:oid:0.9.2342.19200300.100.1.3", "email"],
    ["urn:oid:0.9.2342.19200300.100.1.1", "user"],
    ["department", "value"],
  ])("%s -> %s", (name, cls) => {
    expect(classifyAttribute(name)).toBe(cls);
  });
});

describe("shapes", () => {
  it("maskSamlParsed masks NameID and attribute values but keeps names, formats and issuer", () => {
    const parsed = parseSamlXml(fixture("saml-response-broken.xml"));
    const out = maskSamlParsed(parsed, new Masker({ enabled: true }));
    const json = JSON.stringify(out);
    expect(json).not.toContain("_3b7e4f1a2c9d8e5f6b0a4c7d2e8f1a3b");
    expect(json).not.toContain("bob.builder@contoso.com");
    expect(json).toContain("b***@contoso.com");
    expect(json).toContain("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress");
    expect(json).toContain("https://dev-123456.okta.com/app/exk1abc/sso/saml/metadata");
    expect(json).toContain("nameid-format:transient");
  });

  it("maskDecodedJwt removes the raw token and masks claims", () => {
    const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
    const sig = "SIGNATURESEGMENT123";
    const token = `${b64({ alg: "RS256", typ: "JWT" })}.${b64({
      sub: "00u1abcd",
      email: "Jane.Doe@contoso.com",
      name: "Jane Doe",
      groups: ["Finance-Admins"],
      tid: "tenant-123",
      iss: "https://login.example.com",
    })}.${sig}`;
    const out = maskDecodedJwt(decodeJwt(token), new Masker({ enabled: true }));
    const json = JSON.stringify(out);
    for (const s of ["00u1abcd", "Jane", "Finance-Admins", token, sig]) {
      expect(json).not.toContain(s);
    }
    expect(json).toContain("tenant-123");
    expect(json).toContain("https://login.example.com");
  });

  it("maskSamlXmlText strips NameID, email and signature values", () => {
    const xml = fixture("saml-response-broken.xml").replace(
      "</saml:Issuer>",
      "</saml:Issuer><ds:SignatureValue>SIGSECRET</ds:SignatureValue>",
    );
    const out = maskSamlXmlText(xml, new Masker({ enabled: true }));
    expect(out).not.toContain("_3b7e4f1a2c9d8e5f6b0a4c7d2e8f1a3b");
    expect(out).not.toContain("bob.builder@contoso.com");
    expect(out).not.toContain("SIGSECRET");
    expect(out).toContain("[removed]");
  });
});
