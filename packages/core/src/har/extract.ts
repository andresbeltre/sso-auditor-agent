// Local HAR parsing. Everything here runs on this machine; only the items it returns
// (and only what the tool layer chooses to show from them) ever leave it.
import { inflateRawSync } from "node:zlib";
import { detectIdp, extractErrorCodes, matchMessage } from "../catalog/index.js";
import type { VendorIdp } from "../catalog/types.js";

export type HarItemKind =
  | "saml_response"
  | "saml_request"
  | "oidc_id_token"
  | "oauth_access_token"
  | "oauth_authorization_code"
  | "oauth_error"
  | "idp_error_page";

export type HarSource =
  | "query"
  | "fragment"
  | "form_body"
  | "multipart_body"
  | "redirect_location"
  | "token_response"
  | "response";

export interface HarItem {
  kind: HarItemKind;
  source: HarSource;
  entryIndex: number;
  /** HAR startedDateTime of the entry. */
  timestamp?: string;
  method?: string;
  /** Raw URL where the item was found (local only; show it through maskHarUrl). */
  url: string;
  status?: number;
  binding?: "post" | "redirect";
  idp?: VendorIdp;
  /** Decoded SAML XML, a JWT, or an OAuth error code. Absent for credentials that are never stored. */
  raw?: string;
  /** For tokens: whether the value is a JWT. */
  jwt?: boolean;
  /** For SAML values that were present but could not be decoded. */
  decodeFailed?: boolean;
  /** For OAuth errors: the free-text description (local only; never returned by the tool). */
  errorDescription?: string;
  /** Catalog error codes found (in an error description or an IdP error page). */
  codes?: string[];
  /** For OAuth errors: the authorize request asked for no user interaction (prompt=none). */
  silent?: boolean;
}

export interface HarExtraction {
  entriesScanned: number;
  items: HarItem[];
  /** True when the item or size budget was reached and later items were skipped. */
  truncated: boolean;
}

export class HarParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "HarParseError";
  }
}

/** Per decoded SAML message. */
const MAX_SAML_BYTES = 1024 * 1024;
/** Across all decoded values kept from one HAR. */
const MAX_TOTAL_RAW_BYTES = 50 * 1024 * 1024;
const MAX_ITEMS = 200;
const MAX_BODY_SCAN_CHARS = 2 * 1024 * 1024;
const JWT_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/;
const VENDOR_CODE_RE = /^(AADSTS\d+|MSIS\d{4}|E\d{7})$/i;

/** Query/fragment parameters whose values are structure, not personal data or credentials. */
const KEEP_PARAMS: ReadonlySet<string> = new Set([
  "client_id",
  "response_type",
  "response_mode",
  "scope",
  "prompt",
  "error",
  "sigalg",
  "wa",
  "wtrealm",
]);
/** Kept, but masked recursively as URLs. */
const URL_PARAMS: ReadonlySet<string> = new Set(["redirect_uri", "post_logout_redirect_uri"]);
/** Parameters that only appear in OAuth/OIDC responses or requests. */
const OAUTH_CONTEXT_PARAMS = ["state", "session_state", "iss", "token_type", "expires_in", "grant_type"];

/** Lower-cased name → every value seen, exact-case SAML names first. */
type Params = Map<string, string[]>;
interface ParamSet {
  source: HarSource;
  url: string;
  params: Params;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => v !== null && typeof v === "object" && !Array.isArray(v);
const str = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);

function toParams(entries: Iterable<[string, string]>): Params {
  const out: Params = new Map();
  for (const [k, v] of entries) {
    const key = k.toLowerCase();
    const list = out.get(key) ?? [];
    // The spec spelling (SAMLResponse, id_token) wins over odd-case duplicates.
    if (k === key || k === "SAMLResponse" || k === "SAMLRequest") list.unshift(v);
    else list.push(v);
    out.set(key, list);
  }
  return out;
}
const first = (p: Params, k: string): string | undefined => p.get(k)?.[0];

function safeDecode(v: string): string {
  try {
    return decodeURIComponent(v.replace(/\+/g, " "));
  } catch {
    return v;
  }
}

function parseUrl(raw: string, base?: string): URL | null {
  try {
    return base ? new URL(raw, base) : new URL(raw);
  } catch {
    return null;
  }
}
const isWeb = (u: URL) => u.protocol === "http:" || u.protocol === "https:";
/** origin + path, used to match callback URLs against redirect_uri values. */
const endpointOf = (u: URL) => `${u.protocol}//${u.host}${u.pathname}`.replace(/\/$/, "").toLowerCase();

function urlParamSets(raw: string, querySource: HarSource, fragSource: HarSource): ParamSet[] {
  const u = parseUrl(raw);
  if (!u || u.protocol === "ws:" || u.protocol === "wss:" || u.protocol === "data:") return [];
  const sets: ParamSet[] = [];
  if (u.search.length > 1) sets.push({ source: querySource, url: raw, params: toParams(u.searchParams) });
  if (u.hash.length > 1 && u.hash.includes("=")) {
    sets.push({ source: fragSource, url: raw, params: toParams(new URLSearchParams(u.hash.slice(1))) });
  }
  return sets;
}

function parseMultipart(text: string, mimeType: string): Params {
  const out: [string, string][] = [];
  const m = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(mimeType);
  const boundary = m?.[1] ?? m?.[2];
  if (!boundary) return new Map();
  for (const part of text.split(`--${boundary}`)) {
    const sep = /\r?\n\r?\n/.exec(part);
    if (!sep) continue;
    const head = part.slice(0, sep.index);
    const name = /name="([^"]*)"/i.exec(head)?.[1];
    if (name === undefined || /filename=/i.test(head)) continue;
    out.push([name, part.slice(sep.index + sep[0].length).replace(/\r?\n$/, "")]);
  }
  return toParams(out);
}

function bodyParamSet(req: Obj, url: string): ParamSet | null {
  const post = req["postData"];
  if (!isObj(post)) return null;
  const rawMime = str(post["mimeType"]) ?? "";
  const mime = rawMime.toLowerCase();
  const text = str(post["text"]);
  const listed = Array.isArray(post["params"])
    ? post["params"]
        .filter(isObj)
        .map((p): [string, string] => [str(p["name"]) ?? "", str(p["value"]) ?? ""])
        .filter(([k]) => k !== "")
    : [];
  if (mime.includes("multipart/form-data")) {
    const params = text ? parseMultipart(text, rawMime) : toParams(listed);
    return { source: "multipart_body", url, params };
  }
  if (mime.includes("application/x-www-form-urlencoded") || mime === "") {
    if (text !== undefined && text !== "") return { source: "form_body", url, params: toParams(new URLSearchParams(text)) };
    if (listed.length > 0) {
      // Browsers differ: some list params still URL-encoded, some decoded.
      const dec = (s: string) => (/%[0-9A-Fa-f]{2}/.test(s) ? safeDecode(s) : s);
      return { source: "form_body", url, params: toParams(listed.map(([k, v]): [string, string] => [dec(k), dec(v)])) };
    }
  }
  return null;
}

function responseText(res: Obj, maxChars: number): { text: string; mime: string } | null {
  const content = res["content"];
  if (!isObj(content)) return null;
  let text = str(content["text"]);
  if (text === undefined || text === "") return null;
  if (str(content["encoding"])?.toLowerCase() === "base64") {
    if (text.length > (maxChars * 4) / 3 + 4) return null;
    text = Buffer.from(text, "base64").toString("utf-8");
  }
  if (text.length > maxChars) return null;
  return { text, mime: (str(content["mimeType"]) ?? "").toLowerCase() };
}

function tokenResponseSet(res: Obj, url: string): ParamSet | null {
  const body = responseText(res, MAX_BODY_SCAN_CHARS);
  if (!body) return null;
  let json: unknown;
  try {
    json = JSON.parse(body.text);
  } catch {
    return null;
  }
  if (!isObj(json)) return null;
  const entries = Object.entries(json).filter((e): e is [string, string] => typeof e[1] === "string");
  return { source: "token_response", url, params: toParams(entries) };
}

/** IdP auto-submit forms (`<input name="SAMLResponse" value="...">`) in an HTML response. */
function autoPostSet(res: Obj, url: string): ParamSet | null {
  const page = responseText(res, MAX_BODY_SCAN_CHARS);
  if (!page || !page.mime.includes("html") || !/SAML(Response|Request)/.test(page.text)) return null;
  const found: [string, string][] = [];
  for (const m of page.text.matchAll(/<input\b[^>]*>/gi)) {
    const tag = m[0];
    const name = /\bname\s*=\s*["']?(SAMLResponse|SAMLRequest)\b/i.exec(tag)?.[1];
    const value = /\bvalue\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(tag);
    if (name && value) found.push([name, (value[1] ?? value[2] ?? "").replace(/&#x2b;|&#43;/gi, "+").replace(/&#x3d;|&#61;/gi, "=")]);
  }
  return found.length ? { source: "response", url, params: toParams(found) } : null;
}

function locationOf(res: Obj): string | undefined {
  const redirect = str(res["redirectURL"]);
  if (redirect) return redirect;
  if (!Array.isArray(res["headers"])) return undefined;
  for (const h of res["headers"]) {
    if (isObj(h) && str(h["name"])?.toLowerCase() === "location") return str(h["value"]);
  }
  return undefined;
}

/** Decode a SAMLRequest/SAMLResponse value: base64 XML (POST) or base64 DEFLATE (redirect binding). */
export function decodeSamlParam(value: string): string | null {
  const cleaned = value.replace(/ /g, "+").replace(/\s/g, "");
  if (!/^[A-Za-z0-9+/_-]+=*$/.test(cleaned) || cleaned.length > (MAX_SAML_BYTES * 4) / 3 + 4) return null;
  const bytes = Buffer.from(cleaned, "base64");
  const plain = bytes.toString("utf-8");
  if (plain.trimStart().startsWith("<")) return plain;
  try {
    const inflated = inflateRawSync(bytes, { maxOutputLength: MAX_SAML_BYTES }).toString("utf-8");
    if (inflated.trimStart().startsWith("<")) return inflated;
  } catch {
    // not DEFLATE, or larger than MAX_SAML_BYTES
  }
  return null;
}

const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** A path segment that may identify a person or carry a credential. */
function sensitiveSegment(seg: string): boolean {
  if (seg === "" || GUID_RE.test(seg)) return false;
  if (seg.includes("@")) return true;
  if (/^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$/.test(seg)) return true; // JWT
  if (/^00u[A-Za-z0-9]{10,}$/.test(seg)) return true; // Okta user id
  return /^[A-Za-z0-9_+=~-]{24,}$/.test(seg) && /\d/.test(seg) && /[A-Za-z]/.test(seg);
}

/**
 * Mask a URL for display: query and fragment values become *** (structural parameters kept,
 * redirect URIs masked recursively), sensitive path segments become ***, credentials are dropped.
 */
export function maskHarUrl(raw: string, depth = 0): string {
  const u = parseUrl(raw);
  if (!u) return "[unparseable URL]";
  if (!isWeb(u)) return `${u.protocol}***`;
  const path = u.pathname
    .split("/")
    .map((seg) => (sensitiveSegment(safeDecode(seg)) ? "***" : seg))
    .join("/");
  const maskParams = (p: URLSearchParams): string =>
    [...p]
      .map(([k, v]) => {
        const key = k.toLowerCase();
        let shown = "***";
        if (KEEP_PARAMS.has(key)) shown = encodeURIComponent(v);
        else if (URL_PARAMS.has(key) && depth < 2) shown = encodeURIComponent(maskHarUrl(v, depth + 1));
        return `${encodeURIComponent(k)}=${shown}`;
      })
      .join("&");
  const query = u.search.length > 1 ? `?${maskParams(u.searchParams)}` : "";
  const hash =
    u.hash.length > 1 ? (u.hash.includes("=") ? `#${maskParams(new URLSearchParams(u.hash.slice(1)))}` : "#***") : "";
  return `${u.protocol}//${u.host}${path}${query}${hash}`;
}

function idpOf(url: string): VendorIdp | undefined {
  const d = detectIdp({ url });
  return d && d.source === "url" ? d.idp : undefined;
}

/** Catalog codes in an error description, then codes of catalog entries whose message it matches. */
function descriptionCodes(description: string): string[] {
  const codes = extractErrorCodes(description);
  if (codes.length === 0) for (const e of matchMessage(description).slice(0, 3)) codes.push(e.code);
  return [...new Set(codes)];
}

/**
 * Parse HAR JSON text and return only the SSO-relevant items. Throws HarParseError
 * (with a message that never quotes the content) when the text is not a HAR.
 */
export function extractFromHarText(text: string): HarExtraction {
  let doc: unknown;
  try {
    doc = JSON.parse(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text);
  } catch {
    throw new HarParseError("The file is not valid JSON, so it is not a HAR export.");
  }
  const log = isObj(doc) ? doc["log"] : undefined;
  const entries = isObj(log) ? log["entries"] : undefined;
  if (!Array.isArray(entries)) {
    throw new HarParseError("The JSON has no log.entries array, so it is not a HAR export.");
  }

  // Pass 1: callback endpoints named by authorize requests, and which of them asked for prompt=none.
  const callbacks = new Set<string>();
  const silentCallbacks = new Set<string>();
  for (const entry of entries) {
    if (!isObj(entry) || !isObj(entry["request"])) continue;
    const u = parseUrl(str(entry["request"]["url"]) ?? "");
    const redirect = u?.searchParams.get("redirect_uri");
    const target = redirect ? parseUrl(redirect) : null;
    if (!u || !target) continue;
    callbacks.add(endpointOf(target));
    if (u.searchParams.get("prompt") === "none") silentCallbacks.add(endpointOf(target));
  }

  const items: HarItem[] = [];
  const seen = new Set<string>();
  let rawBytes = 0;
  let truncated = false;
  const push = (item: HarItem, key: string): void => {
    const k = `${item.kind}\0${key}`;
    if (seen.has(k) || truncated) return;
    const size = item.raw ? Buffer.byteLength(item.raw, "utf-8") : 0;
    if (items.length >= MAX_ITEMS || rawBytes + size > MAX_TOTAL_RAW_BYTES) {
      truncated = true;
      return;
    }
    seen.add(k);
    rawBytes += size;
    items.push(item);
  };

  entries.forEach((entry, entryIndex) => {
    if (truncated || !isObj(entry) || !isObj(entry["request"])) return;
    const req = entry["request"];
    const res = isObj(entry["response"]) ? entry["response"] : {};
    const url = str(req["url"]) ?? "";
    const method = str(req["method"])?.toUpperCase();
    const status = typeof res["status"] === "number" && res["status"] > 0 ? res["status"] : undefined;
    const timestamp = str(entry["startedDateTime"]);
    const base = {
      entryIndex,
      ...(timestamp !== undefined ? { timestamp } : {}),
      ...(method !== undefined ? { method } : {}),
    };
    const entryIdp = idpOf(url);

    const sets: ParamSet[] = urlParamSets(url, "query", "fragment");
    const body = bodyParamSet(req, url);
    if (body) sets.push(body);
    const location = locationOf(res);
    if (location) {
      const abs = parseUrl(location, parseUrl(url) ? url : undefined);
      if (abs) sets.push(...urlParamSets(abs.toString(), "redirect_location", "redirect_location"));
    }
    if (body?.params.has("grant_type")) {
      const tok = tokenResponseSet(res, url);
      if (tok) sets.push(tok);
    }
    if (entryIdp) {
      const form = autoPostSet(res, url);
      if (form) sets.push(form);
    }

    let oauthErrorHere = false;
    for (const set of sets) {
      const p = set.params;
      const setUrl = parseUrl(set.url);
      const setIdp = idpOf(set.url);
      const callback = setUrl !== null && callbacks.has(endpointOf(setUrl));
      // OAuth values count only where an OAuth flow is plausible.
      const oauthContext =
        set.source === "token_response" ||
        setIdp !== undefined ||
        (set.source !== "redirect_location" && entryIdp !== undefined) ||
        callback ||
        OAUTH_CONTEXT_PARAMS.some((k) => p.has(k) && k !== "state");
      const at = (extra: Partial<HarItem>): HarItem =>
        ({
          ...base,
          source: set.source,
          url: set.url,
          ...(set.source !== "redirect_location" && status !== undefined ? { status } : {}),
          ...(setIdp ? { idp: setIdp } : {}),
          ...extra,
        }) as HarItem;
      const binding: "post" | "redirect" =
        set.source === "query" || set.source === "fragment" || set.source === "redirect_location" ? "redirect" : "post";

      for (const [param, kind] of [
        ["samlresponse", "saml_response"],
        ["samlrequest", "saml_request"],
      ] as const) {
        const values = p.get(param)?.filter((v) => v.trim() !== "") ?? [];
        if (values.length === 0) continue;
        let xml: string | null = null;
        let used = values[0]!;
        for (const v of values) {
          xml = decodeSamlParam(v);
          if (xml) {
            used = v;
            break;
          }
        }
        push(at(xml ? { kind, binding, raw: xml } : { kind, binding, decodeFailed: true }), used);
      }

      if (!oauthContext && !p.has("state")) continue;
      for (const [param, kind] of [
        ["id_token", "oidc_id_token"],
        ["access_token", "oauth_access_token"],
      ] as const) {
        const v = first(p, param)?.trim();
        if (!v) continue;
        // A token in a plain query string on a non-IdP, non-callback URL is usually an API key.
        if (set.source === "query" && !oauthContext) continue;
        const jwt = JWT_RE.test(v);
        push(at(jwt ? { kind, jwt, raw: v } : { kind, jwt }), v);
      }

      if (!oauthContext) continue;
      const code = first(p, "code");
      if (code && (p.has("state") || p.has("session_state") || p.has("grant_type") || p.has("iss"))) {
        push(at({ kind: "oauth_authorization_code" }), code);
      }

      const error = first(p, "error")?.trim();
      if (error && (p.has("error_description") || p.has("state") || p.has("error_uri") || set.source === "token_response" || setIdp)) {
        const description = first(p, "error_description");
        const codes = description ? descriptionCodes(description) : [];
        const silent = setUrl !== null && silentCallbacks.has(endpointOf(setUrl));
        oauthErrorHere = true;
        push(
          at({
            kind: "oauth_error",
            raw: error,
            ...(description ? { errorDescription: description } : {}),
            ...(codes.length ? { codes } : {}),
            ...(silent ? { silent } : {}),
          }),
          `${error}\0${description ?? ""}`,
        );
      }
    }

    if (entryIdp && !oauthErrorHere) {
      const page = responseText(res, MAX_BODY_SCAN_CHARS);
      const resourceType = str(entry["_resourceType"])?.toLowerCase();
      const isDocument = resourceType === "document" || (resourceType === undefined && page?.mime.includes("html") === true);
      let codes: string[] = [];
      if (page && (page.mime.includes("html") || page.mime.includes("json"))) {
        codes = extractErrorCodes(page.text);
        // Without an error status, only vendor-shaped codes count (scripts mention OAuth words).
        if (status === undefined || status < 400) codes = codes.filter((c) => VENDOR_CODE_RE.test(c));
      }
      if ((status !== undefined && status >= 400 && isDocument) || codes.length > 0) {
        push(
          {
            ...base,
            kind: "idp_error_page",
            source: "response",
            url,
            ...(status !== undefined ? { status } : {}),
            idp: entryIdp,
            ...(codes.length ? { codes: [...new Set(codes)] } : {}),
          },
          `${entryIndex}`,
        );
      }
    }
  });

  return { entriesScanned: entries.length, items, truncated };
}
