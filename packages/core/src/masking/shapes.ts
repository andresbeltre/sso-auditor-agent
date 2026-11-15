import type { ParsedSamlResponse } from "../parsers/saml.js";
import type { DecodedJwt } from "../parsers/jwt.js";
import { REMOVED, type Masker } from "./masker.js";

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

function mapValue(v: unknown, fn: (s: string) => string): unknown {
  if (typeof v === "string") return fn(v);
  if (Array.isArray(v)) return v.map((x) => (typeof x === "string" ? fn(x) : x));
  return v;
}

export function maskClaims(claims: Record<string, unknown>, m: Masker): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(claims)) {
    switch (k) {
      case "sub":
      case "oid":
      case "puid":
      case "uid":
        out[k] = mapValue(v, (s) => m.token("user", s));
        break;
      case "email":
      case "upn":
      case "preferred_username":
      case "unique_name":
      case "login_hint":
        out[k] = mapValue(v, (s) => m.identifier(s));
        break;
      case "name":
      case "given_name":
      case "family_name":
      case "nickname":
      case "middle_name":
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
      case "phone_number":
        out[k] = mapValue(v, (s) => m.token("phone", s));
        break;
      case "sid":
        out[k] = REMOVED;
        break;
      default:
        out[k] = v;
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

function xmlAttr(attrs: string, name: string): string | null {
  const re = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`);
  const match = re.exec(attrs);
  return match ? (match[1] ?? match[2] ?? null) : null;
}

export function maskSamlXmlText(xml: string, m: Masker): string {
  let out = xml.replace(
    SIGNATURE_VALUE_RE,
    (_all, open: string, _content: string, close: string) => `${open}${REMOVED}${close}`,
  );
  out = out.replace(
    NAME_ID_RE,
    (all, open: string, attrs: string, content: string, close: string) =>
      content.trim() === "" || content.includes("<")
        ? all
        : `${open}${m.identifier(content, xmlAttr(attrs, "Format"))}${close}`,
  );
  out = out.replace(ATTRIBUTE_RE, (all, open: string, attrs: string, body: string, close: string) => {
    const name = xmlAttr(attrs, "Name") ?? xmlAttr(attrs, "FriendlyName") ?? "";
    const maskedBody = body.replace(
      ATTRIBUTE_VALUE_RE,
      (whole, vOpen: string, content: string, vClose: string) =>
        content.trim() === "" || content.includes("<")
          ? whole
          : `${vOpen}${m.attributeValue(name, content)}${vClose}`,
    );
    return `${open}${maskedBody}${close}`;
  });
  return m.text(out);
}
