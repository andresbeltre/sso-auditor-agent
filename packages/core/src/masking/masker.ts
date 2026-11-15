import { createHmac, randomBytes } from "node:crypto";
import { maskEmail, maskPatterns } from "./patterns.js";

export const REMOVED = "[removed]";

export const ALWAYS_REMOVED_KEYS: ReadonlySet<string> = new Set([
  "cookie",
  "cookies",
  "set-cookie",
  "authorization",
  "proxy-authorization",
  "password",
  "passwd",
  "client_secret",
  "access_token",
  "refresh_token",
  "id_token",
  "session_token",
  "sessionid",
  "session_id",
  "sid",
  "signature",
  "signaturevalue",
  "rawtoken",
]);

function normalizeKey(k: string): string {
  return k.toLowerCase().replace(/[-_]/g, "");
}

/** Normalised (lower-case, no `-` or `_`) form of ALWAYS_REMOVED_KEYS, used for matching. */
export const ALWAYS_REMOVED_NORMALIZED: ReadonlySet<string> = new Set(
  [...ALWAYS_REMOVED_KEYS].map(normalizeKey),
);

export function isAlwaysRemovedKey(key: string): boolean {
  return ALWAYS_REMOVED_NORMALIZED.has(normalizeKey(key));
}

export type MaskKind = "user" | "person" | "group" | "role" | "ip" | "phone" | "value";
export type AttributeClass =
  | "email"
  | "person"
  | "user"
  | "group"
  | "role"
  | "phone"
  | "ip"
  | "keep"
  | "value";

const KNOWN_OIDS: Record<string, AttributeClass> = {
  "0.9.2342.19200300.100.1.3": "email",
  "2.5.4.42": "person",
  "2.5.4.4": "person",
  "2.16.840.1.113730.3.1.241": "person",
  "2.5.4.3": "person",
  "0.9.2342.19200300.100.1.1": "user",
};

const PERSON_NAMES = new Set([
  "givenname",
  "surname",
  "firstname",
  "lastname",
  "displayname",
  "fullname",
  "name",
  "cn",
  "sn",
  "nickname",
  "manager",
  "familyname",
  "middlename",
]);
const USER_NAMES = new Set([
  "nameidentifier",
  "objectidentifier",
  "uid",
  "userid",
  "employeeid",
  "onpremsid",
  "samaccountname",
  "sub",
  "oid",
]);

export function classifyAttribute(name: string): AttributeClass {
  const oid = /^(?:urn:oid:)?(\d+(?:\.\d+)+)$/i.exec(name.trim());
  if (oid) return KNOWN_OIDS[oid[1]!] ?? "value";

  let seg = name.trim();
  if (/^urn:/i.test(seg) || seg.includes("://")) {
    seg = seg.split(/[/:.]/).filter((s) => s.length > 0).pop() ?? seg;
  }
  const s = seg.toLowerCase();

  if (
    s.includes("tenantid") ||
    s.includes("identityprovider") ||
    s.includes("authnmethodsreferences") ||
    s.includes("authncontext")
  ) {
    return "keep";
  }
  if (s.includes("mail") || s.includes("upn") || s.includes("userprincipalname")) return "email";
  if (s.includes("group") || s.includes("memberof")) return "group";
  if (s.includes("role")) return "role";
  if (s.includes("phone") || s.includes("mobile") || s.includes("telephone")) return "phone";
  if (s.includes("ipaddr") || s.includes("ipaddress")) return "ip";
  if (PERSON_NAMES.has(s)) return "person";
  if (USER_NAMES.has(s)) return "user";
  return "value";
}

const OID_KEYS: ReadonlySet<string> = new Set(["attributeNames", "attribute", "source", "name", "friendlyName"]);

const EMAIL_LIKE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export class Masker {
  readonly enabled: boolean;
  private readonly salt: Buffer;
  private readonly maskToRaws = new Map<string, Set<string>>();
  private readonly rawToMask = new Map<string, string>();
  private redactRe: RegExp | null = null;

  constructor(opts: { enabled: boolean; salt?: Buffer }) {
    this.enabled = opts.enabled;
    this.salt = opts.salt ?? randomBytes(16);
  }

  private record(mask: string, raw: string, redact = true): void {
    const trimmed = raw.trim();
    let set = this.maskToRaws.get(mask);
    if (!set) {
      set = new Set();
      this.maskToRaws.set(mask, set);
    }
    set.add(trimmed);
    // `value`-kind raws (unknown attribute values) stay resolvable but are never redacted
    // globally: they can equal structure we keep, such as an issuer URL.
    if (!redact) return;
    if (!this.rawToMask.has(trimmed) || !this.rawToMask.has(raw)) this.redactRe = null;
    this.rawToMask.set(trimmed, mask);
    this.rawToMask.set(raw, mask);
  }

  token(kind: MaskKind, raw: string): string {
    if (!this.enabled) return raw;
    const trimmed = raw.trim();
    if (trimmed === "") return raw;
    const h = createHmac("sha256", this.salt).update(`${kind}\0${trimmed}`).digest("hex").slice(0, 8);
    const mask = `${kind}_${h}`;
    this.record(mask, raw, kind !== "value");
    return mask;
  }

  email(raw: string): string {
    if (!this.enabled) return raw;
    const trimmed = raw.trim();
    if (!/^[^@\s]+@[^@\s]+$/.test(trimmed)) return this.token("user", raw);
    const mask = maskEmail(trimmed);
    this.record(mask, raw);
    return mask;
  }

  identifier(raw: string, format?: string | null): string {
    if (!this.enabled) return raw;
    const trimmed = raw.trim();
    if (EMAIL_LIKE.test(trimmed) || (format != null && /emailAddress$/i.test(format.trim()))) {
      return this.email(raw);
    }
    return this.token("user", raw);
  }

  attributeValue(attributeName: string, raw: string): string {
    if (!this.enabled) return raw;
    switch (classifyAttribute(attributeName)) {
      case "keep":
        return raw;
      case "email":
        return this.email(raw);
      case "user":
        return this.identifier(raw);
      case "person":
        return this.token("person", raw);
      case "group":
        return this.token("group", raw);
      case "role":
        return this.token("role", raw);
      case "phone":
        return this.token("phone", raw);
      case "ip":
        return this.token("ip", raw);
      default:
        return this.token("value", raw);
    }
  }

  text(s: string): string {
    if (!this.enabled) return s;
    let out = maskPatterns(s, (kind, raw) => {
      if (kind === "email") return this.email(raw);
      return this.token(kind === "ip" ? "ip" : "phone", raw);
    });
    const re = this.redactionRegex();
    if (re) out = out.replace(re, (m) => this.rawToMask.get(m) ?? m);
    return out;
  }

  private redactionRegex(): RegExp | null {
    if (this.redactRe) return this.redactRe;
    const raws = [...this.rawToMask.keys()].filter((r) => r.length >= 3);
    if (raws.length === 0) return null;
    raws.sort((a, b) => b.length - a.length);
    this.redactRe = new RegExp(
      `(?<![A-Za-z0-9])(?:${raws.map(escapeRegExp).join("|")})(?![A-Za-z0-9])`,
      "g",
    );
    return this.redactRe;
  }

  deep(value: unknown, key?: string): unknown {
    if (typeof value === "string") {
      // Attribute names such as the OID 2.5.4.42 are kept (spec); they only look like IPs.
      if (key !== undefined && OID_KEYS.has(key) && /^\d+(\.\d+)+$/.test(value)) return value;
      return this.text(value);
    }
    if (Array.isArray(value)) return value.map((v) => this.deep(v, key));
    if (value !== null && typeof value === "object" && !(value instanceof Date)) {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        out[k] = isAlwaysRemovedKey(k) ? REMOVED : this.deep(v, k);
      }
      return out;
    }
    return value;
  }

  unmask(text: string): string {
    let out = text;
    const masks = [...this.maskToRaws.keys()].sort((a, b) => b.length - a.length);
    for (const mask of masks) {
      const raws = this.maskToRaws.get(mask)!;
      if (raws.size !== 1) continue; // ambiguous: leave masked
      out = out.split(mask).join([...raws][0]!);
    }
    return out;
  }

  resolve(input: string): { value: string; ambiguous: boolean } {
    const raws = this.maskToRaws.get(input);
    if (!raws) return { value: input, ambiguous: false };
    if (raws.size > 1) return { value: input, ambiguous: true };
    return { value: [...raws][0]!, ambiguous: false };
  }
}
