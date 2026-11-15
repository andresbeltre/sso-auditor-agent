import type { ParsedSamlResponse } from "../parsers/saml.js";
import type { DecodedJwt } from "../parsers/jwt.js";
import { REMOVED, classifyAttribute, type Masker } from "./masker.js";

export function maskSamlParsed(p: ParsedSamlResponse, m: Masker): ParsedSamlResponse {
  return {
    ...p,
    statusMessage: p.statusMessage === null ? null : m.text(p.statusMessage),
    parseErrors: p.parseErrors.map((e) => m.text(e)),
    assertions: p.assertions.map((a) => {
      const attributes: Record<string, string[]> = {};
      for (const [name, values] of Object.entries(a.attributes)) {
        attributes[name] = values.map((v) => m.attributeValue(name, v));
      }
      return {
        ...a,
        subject: {
          ...a.subject,
          nameId:
            a.subject.nameId === null
              ? null
              : m.identifier(a.subject.nameId, a.subject.nameIdFormat),
        },
        attributes,
      };
    }),
  };
}

// Masks every string/number leaf with fn. Other non-null leaves (booleans) are removed;
// null stays null (carries no data). Objects and arrays are walked.
function mapValue(v: unknown, fn: (s: string) => string): unknown {
  if (typeof v === "string") return fn(v);
  if (typeof v === "number" || typeof v === "bigint") return fn(String(v));
  if (v === null || v === undefined) return v;
  if (Array.isArray(v)) return v.map((x) => mapValue(x, fn));
  if (typeof v === "object") {
    const o: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) o[k] = mapValue(x, fn);
    return o;
  }
  return REMOVED;
}

// Claims that carry protocol structure, never personal data.
const KEPT_CLAIMS: ReadonlySet<string> = new Set(
  ["iss", "aud", "tid", "azp", "appid", "ver", "scp", "amr", "acr", "nonce", "iat", "exp", "nbf",
   "authtime", "athash", "chash", "idp", "uti"],
);

export function maskClaims(claims: Record<string, unknown>, m: Masker): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(claims)) {
    // Claim names vary in case and separators (given_Name, Family-Name): match on a normalised key.
    const n = k.toLowerCase().replace(/[-_]/g, "");
    switch (n) {
      case "sub":
      case "oid":
      case "puid":
      case "uid":
        out[k] = mapValue(v, (s) => m.token("user", s));
        break;
      case "email":
      case "upn":
      case "preferredusername":
      case "uniquename":
      case "loginhint":
        out[k] = mapValue(v, (s) => m.identifier(s));
        break;
      case "name":
      case "givenname":
      case "familyname":
      case "nickname":
      case "middlename":
        out[k] = mapValue(v, (s) => m.token("person", s));
        break;
      case "groups":
        out[k] = mapValue(v, (s) => m.token("group", s));
        break;
      case "roles":
      case "role":
        out[k] = mapValue(v, (s) => m.token("role", s));
        break;
      case "ipaddr":
        out[k] = mapValue(v, (s) => m.token("ip", s));
        break;
      case "phonenumber":
        out[k] = mapValue(v, (s) => m.token("phone", s));
        break;
      case "sid":
        out[k] = REMOVED;
        break;
      default: {
        const cls = classifyAttribute(n);
        if (KEPT_CLAIMS.has(n) || cls === "value" || cls === "keep" || typeof v === "boolean") {
          out[k] = v;
        } else {
          out[k] = mapValue(v, (s) => m.attributeValue(n, s));
        }
      }
    }
  }
  return out;
}

export function maskDecodedJwt(d: DecodedJwt, m: Masker): Record<string, unknown> {
  const decodeError =
    d.decodeError === null || !m.enabled
      ? d.decodeError
      : d.decodeError.split(": ")[0]!;
  return {
    ...d,
    header: { ...d.header },
    payload: maskClaims(d.payload as Record<string, unknown>, m),
    rawToken: REMOVED,
    decodeError,
  };
}

const NS = "(?:[\\w.-]+:)?";
const SIGNATURE_VALUE_RE = new RegExp(
  `(<${NS}SignatureValue\\b[^>]*(?<!/)>)([\\s\\S]*?)(</${NS}SignatureValue>)`,
  "g",
);
const NAME_ID_RE = new RegExp(`(<${NS}NameID\\b([^>]*?)(?<!/)>)([\\s\\S]*?)(</${NS}NameID>)`, "g");
const ATTRIBUTE_RE = new RegExp(
  `(<${NS}Attribute\\b([^>]*?)(?<!/)>)([\\s\\S]*?)(</${NS}Attribute>)`,
  "g",
);
const ATTRIBUTE_VALUE_RE = new RegExp(
  `(<${NS}AttributeValue\\b[^>]*(?<!/)>)([\\s\\S]*?)(</${NS}AttributeValue>)`,
  "g",
);

// Masks element inner text. CDATA wrappers and comments are stripped first; if markup
// remains, the whole inner text is masked as one opaque value (fail closed).
function maskInner(content: string, m: Masker, fn: (s: string) => string): string {
  const cleaned = content
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1");
  if (cleaned.trim() === "") return content;
  if (cleaned.includes("<")) return m.token("value", content);
  return fn(cleaned);
}

function xmlAttr(attrs: string, name: string): string | null {
  const re = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`);
  const match = re.exec(attrs);
  return match ? (match[1] ?? match[2] ?? null) : null;
}

const SESSION_INDEX_RE = /(\bSessionIndex\s*=\s*)(?:"[^"]*"|'[^']*')/g;

/**
 * Replaces SignatureValue content and SessionIndex attribute values (a session token)
 * with [removed]. Applies whether or not masking is on.
 */
export function removeSignatureValues(xml: string): string {
  return xml
    .replace(
      SIGNATURE_VALUE_RE,
      (_all, open: string, _content: string, close: string) => `${open}${REMOVED}${close}`,
    )
    .replace(SESSION_INDEX_RE, (_all, lead: string) => `${lead}"${REMOVED}"`);
}

export function maskSamlXmlText(xml: string, m: Masker): string {
  let out = removeSignatureValues(xml);
  out = out.replace(
    NAME_ID_RE,
    (_all, open: string, attrs: string, content: string, close: string) =>
      `${open}${maskInner(content, m, (c) => m.identifier(c, xmlAttr(attrs, "Format")))}${close}`,
  );
  out = out.replace(ATTRIBUTE_RE, (all, open: string, attrs: string, body: string, close: string) => {
    const name = xmlAttr(attrs, "Name") ?? xmlAttr(attrs, "FriendlyName") ?? "";
    const maskedBody = body.replace(
      ATTRIBUTE_VALUE_RE,
      (_whole, vOpen: string, content: string, vClose: string) =>
        `${vOpen}${maskInner(content, m, (c) => m.attributeValue(name, c))}${vClose}`,
    );
    return `${open}${maskedBody}${close}`;
  });
  return m.text(out);
}
