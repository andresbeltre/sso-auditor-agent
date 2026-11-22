import { describe, it, expect } from "vitest";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readFileSync } from "node:fs";
import { deflateRawSync } from "node:zlib";
import {
  extractFromHarText,
  decodeSamlParam,
  maskHarUrl,
  HarParseError,
} from "../../src/har/extract.js";

const HAR_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../../fixtures/har");
const read = (n: string) => readFileSync(path.join(HAR_DIR, `${n}.har`), "utf-8");
const kinds = (n: string) => extractFromHarText(read(n)).items.map((i) => [i.kind, i.source]);

describe("extractFromHarText", () => {
  it("SAML POST: urlencoded, multipart text and multipart params", () => {
    const { entriesScanned, items } = extractFromHarText(read("saml-post"));
    expect(entriesScanned).toBe(5);
    expect(items.map((i) => [i.entryIndex, i.kind, i.source, i.binding])).toEqual([
      [1, "saml_response", "form_body", "post"],
      [2, "saml_request", "multipart_body", "post"],
      [3, "saml_response", "multipart_body", "post"],
    ]);
    expect(items.every((i) => i.raw?.startsWith("<samlp:"))).toBe(true);
    expect(items[1]!.idp).toBe("adfs");
    expect(items[0]!.timestamp).toMatch(/^2026-11-15T/);
    expect(items[0]!.status).toBe(302);
  });

  it("SAML redirect: DEFLATE SAMLRequest from Location (deduplicated) and plain base64 on a Ping path", () => {
    const { items } = extractFromHarText(read("saml-redirect"));
    expect(items.map((i) => [i.entryIndex, i.kind, i.source, i.binding, i.idp])).toEqual([
      [0, "saml_request", "redirect_location", "redirect", "entra"],
      [2, "saml_request", "query", "redirect", "ping"],
    ]);
    expect(items[0]!.raw).toContain("<samlp:AuthnRequest");
    expect(items[1]!.raw).toContain("<samlp:AuthnRequest");
  });

  it("OIDC: fragment, form_post and token response; opaque tokens and codes carry no raw value", () => {
    const { items } = extractFromHarText(read("oidc-code-id-token"));
    expect(items.map((i) => [i.entryIndex, i.kind, i.source])).toEqual([
      [0, "oidc_id_token", "redirect_location"],
      [0, "oauth_authorization_code", "redirect_location"],
      [1, "oidc_id_token", "form_body"],
      [1, "oauth_authorization_code", "form_body"],
      [2, "oauth_access_token", "token_response"],
      [3, "oauth_access_token", "token_response"],
    ]);
    const [idTok, code, , , jwtAccess, opaque] = items;
    expect(idTok!.jwt).toBe(true);
    expect(idTok!.raw?.split(".")).toHaveLength(3);
    expect(code!.raw).toBeUndefined();
    expect(jwtAccess!.jwt).toBe(true);
    expect(opaque!.jwt).toBe(false);
    expect(opaque!.raw).toBeUndefined();
    expect(opaque!.idp).toBe("okta");
  });

  it("errors: OIDC error redirect and IdP error pages with codes", () => {
    const { items } = extractFromHarText(read("error-redirect"));
    expect(items.map((i) => [i.entryIndex, i.kind, i.status, i.idp, i.codes])).toEqual([
      [0, "oauth_error", undefined, undefined, ["AADSTS50105"]],
      [2, "idp_error_page", 403, "okta", ["E0000006"]],
      [3, "idp_error_page", 200, "entra", ["AADSTS50011"]],
      [4, "idp_error_page", 500, "adfs", ["MSIS7012"]],
    ]);
    expect(items[0]!.raw).toBe("access_denied");
  });

  it("noise only: nothing extracted", () => {
    expect(kinds("noise")).toEqual([]);
  });

  it("malformed or non-HAR JSON: HarParseError without echoing content", () => {
    const secret = "patrizia.exampleton@example.com";
    for (const text of [`{"log": {"entries": [ "${secret}"`, `{"${secret}": 1}`, `[1,2]`]) {
      try {
        extractFromHarText(text);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(HarParseError);
        expect(String((err as Error).message)).not.toContain("patrizia");
      }
    }
  });

  it("tolerates junk entries and missing fields", () => {
    const har = JSON.stringify({ log: { entries: [null, 1, {}, { request: {} }, { request: { url: "not a url" } }] } });
    expect(extractFromHarText(har)).toEqual({ entriesScanned: 5, items: [] });
  });
});

describe("decodeSamlParam", () => {
  const xml = "<samlp:AuthnRequest ID=\"_x\"/>";
  it("decodes plain base64, DEFLATE base64, and base64 whose + became spaces", () => {
    expect(decodeSamlParam(Buffer.from(xml).toString("base64"))).toBe(xml);
    expect(decodeSamlParam(deflateRawSync(Buffer.from(xml)).toString("base64"))).toBe(xml);
    const withPlus = Buffer.from("<a>ûï¿</a>").toString("base64");
    expect(withPlus).toMatch(/[+/]/);
    expect(decodeSamlParam(withPlus.replace(/\+/g, " "))).toBe("<a>ûï¿</a>");
  });
  it("returns null for non-SAML values", () => {
    expect(decodeSamlParam("not base64 !!")).toBeNull();
    expect(decodeSamlParam(Buffer.from("hello").toString("base64"))).toBeNull();
  });
});

describe("maskHarUrl", () => {
  it("masks query and fragment values except structural parameters, and drops URL credentials", () => {
    const out = maskHarUrl(
      "https://user:pw@login.example.com/t/authorize?client_id=abc&state=s3cret&login_hint=pat%40example.com&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb#code=XYZ&error=access_denied",
    );
    expect(out).toBe(
      "https://login.example.com/t/authorize?client_id=abc&state=***&login_hint=***&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb#code=***&error=access_denied",
    );
    expect(maskHarUrl("nope")).toBe("[unparseable URL]");
  });
});
