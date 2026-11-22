import type { StoredArtifact } from "../artifacts/store.js";
import type { Masker } from "../masking/masker.js";
import { maskSamlParsed } from "../masking/shapes.js";
import { decodeBase64Saml, parseSamlXml } from "../parsers/saml.js";
import { parseIdpMetadata, parseSpMetadata } from "../parsers/metadata.js";
import { decodeJwt } from "../parsers/jwt.js";
import { lookupErrorCode } from "../validators/error-codes.js";
import { looksLikeHar } from "../har/detect.js";

// A short single-line file is shown only if it is a known error code or has a strict code shape.
const CODE_SHAPE =
  /^(AADSTS\d+|[A-Z][A-Za-z]*\d{3,}|[a-z]+(?:_[a-z]+)+|urn:oasis:names:tc:SAML:[\d.]+:status:\w+)$/;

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
      if (lookupErrorCode(t) !== null || CODE_SHAPE.test(t)) return { code: m.text(t) };
      return {
        length: t.length,
        note: "Short text; not shown. If it is an error code, pass it to lookup_error_code.",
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
