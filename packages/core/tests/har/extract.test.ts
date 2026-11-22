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
    expect(extractFromHarText(har)).toEqual({ entriesScanned: 5, items: [], truncated: false });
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

const harOf = (entries: unknown[]) => JSON.stringify({ log: { entries } });
const get = (url: string, status = 200, response: Record<string, unknown> = {}, extra: Record<string, unknown> = {}) => ({
  startedDateTime: "2026-11-15T10:00:00.000Z",
  request: { method: "GET", url, headers: [] },
  response: { status, headers: [], content: { mimeType: "text/html" }, ...response },
  ...extra,
});

describe("extractFromHarText false positives and edge cases", () => {
  it("ignores code/error/state and API tokens on unrelated sites", () => {
    const fakeJwt = "eyJhbGciOiJub25lIn0.eyJ4IjoxfQ.sig";
    const { items } = extractFromHarText(
      harOf([
        get("https://maps.example.net/geo?code=94107&state=CA"),
        get("https://maps.example.net/geo?error=none&state=CA"),
        get(`https://tiles.example.net/v4/a.json?access_token=${fakeJwt}`),
        get(`wss://hub.example.net/signalr?access_token=${fakeJwt}`),
      ]),
    );
    expect(items).toEqual([]);
  });

  it("accepts code and error on a callback named by an authorize request, and flags prompt=none", () => {
    const authorize =
      "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=c&prompt=none&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb";
    const { items } = extractFromHarText(
      harOf([
        get(authorize, 302),
        get("https://app.example.com/cb?error=login_required&error_description=AADSTS50058%3A+silent&state=s"),
        get("https://app.example.com/cb?code=abc&state=s"),
      ]),
    );
    expect(items.map((i) => [i.kind, i.silent])).toEqual([
      ["oauth_error", true],
      ["oauth_authorization_code", undefined],
    ]);
    expect(items[0]!.codes).toEqual(["AADSTS50058"]);
  });

  it("IdP API 4xx noise is not a page; JSON bodies with catalog codes are", () => {
    const { items } = extractFromHarText(
      harOf([
        get("https://dev-1.okta.com/api/v1/sessions/me", 404, { content: { mimeType: "application/json", text: "{}" } }, { _resourceType: "xhr" }),
        get(
          "https://dev-1.okta.com/api/v1/authn",
          401,
          { content: { mimeType: "application/json", text: '{"errorCode":"E0000004"}' } },
          { _resourceType: "xhr" },
        ),
      ]),
    );
    expect(items.map((i) => [i.kind, i.entryIndex, i.codes])).toEqual([["idp_error_page", 1, ["E0000004"]]]);
  });

  it("prefers the decodable exact-case SAMLResponse over an odd-case duplicate", () => {
    const xml = "<samlp:Response/>";
    const body = `samlresponse=junk&SAMLResponse=${encodeURIComponent(Buffer.from(xml).toString("base64"))}`;
    const { items } = extractFromHarText(
      harOf([
        {
          request: { method: "POST", url: "https://sp.example.com/acs", postData: { mimeType: "application/x-www-form-urlencoded", text: body } },
          response: { status: 302 },
        },
      ]),
    );
    expect(items[0]!.raw).toBe(xml);
  });

  it("reads an IdP auto-post form when the ACS POST body is missing", () => {
    const b64 = Buffer.from("<samlp:Response/>").toString("base64");
    const { items } = extractFromHarText(
      harOf([
        get("https://dev-1.okta.com/app/x/sso/saml", 200, {
          content: { mimeType: "text/html", text: `<form><input type="hidden" name="SAMLResponse" value="${b64}"/></form>` },
        }),
      ]),
    );
    expect(items.map((i) => [i.kind, i.source, i.binding, i.raw])).toEqual([["saml_response", "response", "post", "<samlp:Response/>"]]);
  });

  it("caps items and flags truncation", () => {
    const entries = Array.from({ length: 250 }, (_, i) =>
      get(`https://dev-1.okta.com/app/x/sso/saml?SAMLRequest=${encodeURIComponent(Buffer.from(`<r n="${i}"/>`).toString("base64"))}`),
    );
    const r = extractFromHarText(harOf(entries));
    expect(r.items).toHaveLength(200);
    expect(r.truncated).toBe(true);
  });

  it("refuses SAML values that inflate past 1 MB", () => {
    const big = deflateRawSync(Buffer.from(`<a>${"x".repeat(2 * 1024 * 1024)}</a>`)).toString("base64");
    expect(decodeSamlParam(big)).toBeNull();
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
  it("masks personal or secret path segments and redirect_uri recursively; keeps tenant GUIDs", () => {
    expect(maskHarUrl("https://app.example.com/users/pat.example%40example.com/cb")).toBe("https://app.example.com/users/***/cb");
    expect(maskHarUrl("https://dev-1.okta.com/api/v1/users/00u1abcdEFGH2345ijkl/factors")).toBe(
      "https://dev-1.okta.com/api/v1/users/***/factors",
    );
    expect(maskHarUrl("https://x.example.com/t/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl/x")).toBe(
      "https://x.example.com/t/***/x",
    );
    expect(maskHarUrl("https://login.microsoftonline.com/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/saml2")).toBe(
      "https://login.microsoftonline.com/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/saml2",
    );
    const masked = maskHarUrl(
      "https://login.example.com/authorize?redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb%3Fu%3Dpat.example%40example.com",
    );
    expect(decodeURIComponent(masked)).toBe("https://login.example.com/authorize?redirect_uri=https://app.example.com/cb?u=***");
  });
  it("hides non-web schemes", () => {
    expect(maskHarUrl("com.example.app:/cb?code=XYZ")).toBe("com.example.app:***");
    expect(maskHarUrl("data:text/html,secret")).toBe("data:***");
  });
});
