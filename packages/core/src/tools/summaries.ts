import type { StoredArtifact } from "../artifacts/store.js";
import type { Masker } from "../masking/masker.js";
import { maskSamlParsed } from "../masking/shapes.js";
import { decodeBase64Saml, parseSamlXml } from "../parsers/saml.js";
import { parseIdpMetadata, parseSpMetadata } from "../parsers/metadata.js";
import { decodeJwt } from "../parsers/jwt.js";
import { CATALOG, extractErrorCodes, vendorOfCode } from "../catalog/index.js";
import { looksLikeHar } from "../har/detect.js";

/**
 * Standard OAuth 2.0 / OIDC error codes: RFC 6749 sections 4.1.2.1, 4.2.2.1 and 5.2,
 * RFC 6750 section 3.1, OpenID Connect Core 1.0 section 3.1.2.6, RFC 8628 section 3.5.
 */
const OAUTH_ERROR_CODES: ReadonlySet<string> = new Set([
  "invalid_request", "unauthorized_client", "access_denied", "unsupported_response_type",
  "invalid_scope", "server_error", "temporarily_unavailable", "invalid_client", "invalid_grant",
  "unsupported_grant_type", "invalid_token", "insufficient_scope", "interaction_required",
  "login_required", "account_selection_required", "consent_required", "invalid_request_uri",
  "invalid_request_object", "request_not_supported", "request_uri_not_supported",
  "registration_not_supported", "authorization_pending", "slow_down", "expired_token",
]);

const STATUS_URN = /^urn:oasis:names:tc:SAML:2\.0:status:[A-Za-z]+$/i;

const CATALOG_KEYS: ReadonlySet<string> = new Set(
  CATALOG.flatMap((e) => [e.code, ...(e.aliases ?? [])]).map((k) => k.toLowerCase()),
);

/**
 * True when the whole (trimmed) text is an error code that may be shown as-is: a catalog
 * code or alias, a vendor-format code (AADSTS..., Okta E000..., MSIS...), a SAML 2.0
 * status URN, or a standard OAuth/OIDC error code. Anything else may be a person's name or ID.
 */
export function isKnownCodeShape(text: string): boolean {
  const t = text.trim();
  if (!t) return false;
  return (
    CATALOG_KEYS.has(t.toLowerCase()) ||
    vendorOfCode(t) !== null ||
    STATUS_URN.test(t) ||
    OAUTH_ERROR_CODES.has(t)
  );
}

export function summarizeArtifact(a: StoredArtifact, m: Masker): Record<string, unknown> {
  switch (a.type) {
    case "saml_assertion_b64":
    case "saml_response_xml": {
      const xml = a.type === "saml_assertion_b64" ? decodeBase64Saml(a.content) : a.content;
      const p = maskSamlParsed(parseSamlXml(xml), m);
      return {
        kind: p.type,
        issuer: p.issuer,
        statusCode: p.statusCode,
        destination: p.destination,
        isSigned: p.isSigned,
        assertions: p.assertions.map((s) => ({
          issuer: s.issuer,
          nameId: s.subject.nameId,
          nameIdFormat: s.subject.nameIdFormat,
          audiences: s.conditions.audiences,
          notBefore: s.conditions.notBefore,
          notOnOrAfter: s.conditions.notOnOrAfter,
          attributeNames: Object.keys(s.attributes),
          isSigned: s.isSigned,
        })),
        parseErrors: p.parseErrors,
      };
    }
    case "idp_metadata_xml": {
      const p = parseIdpMetadata(a.content);
      return {
        entityId: p.entityId,
        ssoServices: p.ssoServices.map((s) => ({ binding: s.binding, location: s.location })),
        nameIdFormats: p.nameIdFormats,
        certificateCount: p.certificates.length,
        wantAuthnRequestsSigned: p.wantAuthnRequestsSigned,
      };
    }
    case "sp_metadata_xml": {
      const p = parseSpMetadata(a.content);
      return {
        entityId: p.entityId,
        acsServices: p.acsServices.map((s) => ({ binding: s.binding, location: s.location })),
        nameIdFormats: p.nameIdFormats,
        certificateCount: p.certificates.length,
        wantAssertionsSigned: p.wantAssertionsSigned,
      };
    }
    case "jwt_token": {
      const d = decodeJwt(a.content);
      const sub = d.payload.sub;
      return {
        header: { alg: d.header.alg, typ: d.header.typ, kid: d.header.kid },
        iss: d.payload.iss,
        aud: d.payload.aud,
        exp: d.payload.exp,
        iat: d.payload.iat,
        nbf: d.payload.nbf,
        isExpired: d.isExpired,
        sub: typeof sub === "string" ? m.token("user", sub) : sub,
        claimNames: Object.entries(d.payload)
          .filter(([, v]) => v !== null && v !== undefined)
          .map(([k]) => k),
      };
    }
    case "error_code": {
      const t = a.content.trim();
      if (isKnownCodeShape(t)) return { code: m.text(t) };
      const codes = extractErrorCodes(t);
      for (const word of t.match(/[a-z]+(?:_[a-z]+)+/g) ?? []) {
        if (OAUTH_ERROR_CODES.has(word) && !codes.includes(word)) codes.push(word);
      }
      return {
        length: t.length,
        note: "Short text; not shown. If it is an error code, pass it to lookup_error_code.",
        ...(codes.length > 0 ? { errorCodes: codes } : {}),
      };
    }
    default:
      if (looksLikeHar(a.content)) {
        return { kind: "har", note: "HAR capture; content not shown. Call extract_from_har with this artifact_id." };
      }
      return {
        lines: a.content.split(/\r?\n/).length,
        note: "Type not recognised; content not shown.",
      };
  }
}
