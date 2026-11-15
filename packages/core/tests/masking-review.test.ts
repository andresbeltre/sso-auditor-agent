import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { Masker } from "../src/masking/masker.js";
import { maskDecodedJwt, maskSamlXmlText, maskClaims } from "../src/masking/shapes.js";
import { decodeJwt } from "../src/parsers/jwt.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const fixture = (name: string) =>
  readFileSync(resolve(__dirname, "../../../fixtures", name), "utf-8");

describe("masking review fixes", () => {
  const on = () => new Masker({ enabled: true });
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const jwtOf = (payload: unknown) => `${b64({ alg: "none" })}.${b64(payload)}.SIGSEG`;

  it("masks IPs followed by a period", () => {
    const out = on().text("from 203.0.113.42. and 2001:db8::1. done");
    expect(out).not.toContain("203.0.113.42");
    expect(out).not.toContain("2001:db8::1");
    expect(on().text("version 1.2.3.4.5 ok")).toBe("version 1.2.3.4.5 ok");
  });

  it("maskClaims coerces numbers and walks objects", () => {
    const out = JSON.stringify(
      maskClaims(
        {
          sub: 123456789,
          uid: 987654321,
          phone_number: 4155550134,
          name: { first: "Jane", last: "Doe", flag: true },
          groups: [{ id: "Finance-Admins" }, 4242],
          roles: ["Admin"],
          ipaddr: "198.51.100.7",
          sid: "sess-1",
          tid: "tenant-123",
        },
        on(),
      ),
    );
    for (const s of ["123456789", "987654321", "4155550134", "Jane", "Doe", "Finance-Admins", "4242", "Admin", "198.51.100.7", "sess-1", "true"]) {
      expect(out).not.toContain(s);
    }
    expect(out).toContain("tenant-123");
    expect(out).toContain("[removed]");
    expect(out).toMatch(/role_[0-9a-f]{8}/);
    expect(out).toMatch(/ip_[0-9a-f]{8}/);
    expect(out).toMatch(/phone_[0-9a-f]{8}/);
  });

  it("deep() normalises always-removed keys", () => {
    const keys = ["accessToken", "idToken", "clientSecret", "sessionToken", "Set-Cookie", "set_cookie", "refresh-token"];
    const input = Object.fromEntries(keys.map((k) => [k, "secret"]));
    const out = new Masker({ enabled: false }).deep(input) as Record<string, unknown>;
    for (const k of keys) expect(out[k]).toBe("[removed]");
  });

  it("maskSamlXmlText fails closed on CDATA and comments", () => {
    const xml =
      `<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"><![CDATA[carol@acme.com]]></saml:NameID>` +
      `<saml:Attribute Name="department"><saml:AttributeValue>Fin<!-- c -->ance</saml:AttributeValue></saml:Attribute>` +
      `<saml:Attribute Name="x"><saml:AttributeValue><a>Secret</a></saml:AttributeValue></saml:Attribute>`;
    const out = maskSamlXmlText(xml, on());
    for (const s of ["carol@acme.com", "CDATA", "Finance", "Secret"]) expect(out).not.toContain(s);
    expect(out).toContain("c***@acme.com");
  });

  it("maskSamlXmlText masks attribute values", () => {
    const out = maskSamlXmlText(fixture("saml-response-broken.xml"), on());
    expect(out).not.toContain("bob.builder@contoso.com");
    expect(out).toContain("b***@contoso.com");
  });

  it("disabled masker still removes rawToken and SignatureValue", () => {
    const m = new Masker({ enabled: false });
    const token = jwtOf({ sub: "u1", name: "Jane Doe" });
    const out = maskDecodedJwt(decodeJwt(token), m);
    expect(JSON.stringify(out)).not.toContain(token);
    expect(out["rawToken"]).toBe("[removed]");
    expect((out["payload"] as Record<string, unknown>)["sub"]).toBe("u1");
    const xml = maskSamlXmlText(
      "<ds:SignatureValue>SIGSECRET</ds:SignatureValue><saml:NameID>bob@x.com</saml:NameID>",
      m,
    );
    expect(xml).not.toContain("SIGSECRET");
    expect(xml).toContain("bob@x.com");
  });
});
