// Local HAR parsing. Everything here runs on this machine; only the items it returns
// (and only what the tool layer chooses to show from them) ever leave it.
import { inflateRawSync } from "node:zlib";
import { detectIdp, extractErrorCodes } from "../catalog/index.js";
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
  /** Decoded SAML XML, a JWT, or an error code. Absent for credentials that are never stored. */
  raw?: string;
  /** For tokens: whether the value is a JWT. */
  jwt?: boolean;
  /** For SAML values that were present but could not be decoded. */
  decodeFailed?: boolean;
  errorDescription?: string;
  /** Catalog error codes seen (error descriptions, IdP error pages). */
  codes?: string[];
}

export interface HarExtraction {
  entriesScanned: number;
  items: HarItem[];
}

export class HarParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "HarParseError";
  }
}

const MAX_INFLATE_BYTES = 10 * 1024 * 1024;
const MAX_BODY_SCAN_CHARS = 2 * 1024 * 1024;
const JWT_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/;
const VENDOR_CODE_RE = /^(AADSTS\d+|MSIS\d{4})$/i;

/** Query/fragment parameters whose values are structure, not personal data or credentials. */
const KEEP_PARAMS: ReadonlySet<string> = new Set([
  "client_id",
  "response_type",
  "response_mode",
  "scope",
  "prompt",
  "redirect_uri",
  "error",
  "sigalg",
  "wa",
  "wtrealm",
]);

type Params = Map<string, string>;
interface ParamSet {
  source: HarSource;
  url: string;
  params: Params;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => v !== null && typeof v === "object" && !Array.isArray(v);
const str = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);

function lowerKeys(entries: Iterable<[string, string]>): Params {
  const out: Params = new Map();
  for (const [k, v] of entries) {
    const key = k.toLowerCase();
    if (!out.has(key)) out.set(key, v);
  }
  return out;
}

function safeDecode(v: string): string {
  try {
    return decodeURIComponent(v.replace(/\+/g, " "));
  } catch {
    return v;
  }
}

function urlParamSets(raw: string, querySource: HarSource, fragSource: HarSource): ParamSet[] {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return [];
  }
  const sets: ParamSet[] = [];
  if (u.search.length > 1) sets.push({ source: querySource, url: raw, params: lowerKeys(u.searchParams) });
  if (u.hash.length > 1 && u.hash.includes("=")) {
    sets.push({ source: fragSource, url: raw, params: lowerKeys(new URLSearchParams(u.hash.slice(1))) });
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
  return lowerKeys(out);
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
    const params = text ? parseMultipart(text, rawMime) : lowerKeys(listed);
    return { source: "multipart_body", url, params };
  }
  if (mime.includes("application/x-www-form-urlencoded") || mime === "") {
    if (text !== undefined && text !== "") return { source: "form_body", url, params: lowerKeys(new URLSearchParams(text)) };
    if (listed.length > 0) {
      return {
        source: "form_body",
        url,
        params: lowerKeys(listed.map(([k, v]): [string, string] => [safeDecode(k), v.includes("%") ? safeDecode(v) : v])),
      };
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
  return { source: "token_response", url, params: lowerKeys(entries) };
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
  if (!/^[A-Za-z0-9+/_-]+=*$/.test(cleaned)) return null;
  const bytes = Buffer.from(cleaned, "base64");
  const plain = bytes.toString("utf-8");
  if (plain.trimStart().startsWith("<")) return plain;
  try {
    const inflated = inflateRawSync(bytes, { maxOutputLength: MAX_INFLATE_BYTES }).toString("utf-8");
    if (inflated.trimStart().startsWith("<")) return inflated;
  } catch {
    // not DEFLATE
  }
  return null;
}

/** Replace query and fragment values with *** except structural parameters; drop URL credentials. */
export function maskHarUrl(raw: string): string {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return "[unparseable URL]";
  }
  u.username = "";
  u.password = "";
  const maskParams = (p: URLSearchParams): string =>
    [...p]
      .map(([k, v]) => `${encodeURIComponent(k)}=${KEEP_PARAMS.has(k.toLowerCase()) ? encodeURIComponent(v) : "***"}`)
      .join("&");
  const query = u.search.length > 1 ? `?${maskParams(u.searchParams)}` : "";
  const hash =
    u.hash.length > 1 ? (u.hash.includes("=") ? `#${maskParams(new URLSearchParams(u.hash.slice(1)))}` : "#***") : "";
  return `${u.protocol}//${u.host}${u.pathname}${query}${hash}`;
}

function idpOf(url: string): VendorIdp | undefined {
  const d = detectIdp({ url });
  return d && d.source === "url" ? d.idp : undefined;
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

  const items: HarItem[] = [];
  const seen = new Set<string>();
  const push = (item: HarItem, key: string): void => {
    const k = `${item.kind}\0${key}`;
    if (seen.has(k)) return;
    seen.add(k);
    items.push(item);
  };

  entries.forEach((entry, entryIndex) => {
    if (!isObj(entry) || !isObj(entry["request"])) return;
    const req = entry["request"];
    const res = isObj(entry["response"]) ? entry["response"] : {};
    const url = str(req["url"]) ?? "";
    const method = str(req["method"])?.toUpperCase();
    const status = typeof res["status"] === "number" ? res["status"] : undefined;
    const timestamp = str(entry["startedDateTime"]);
    const base = {
      entryIndex,
      ...(timestamp !== undefined ? { timestamp } : {}),
      ...(method !== undefined ? { method } : {}),
    };

    const sets: ParamSet[] = urlParamSets(url, "query", "fragment");
    const body = bodyParamSet(req, url);
    if (body) sets.push(body);
    const location = locationOf(res);
    if (location) {
      let abs: string | undefined;
      try {
        abs = new URL(location, url || undefined).toString();
      } catch {
        abs = undefined;
      }
      if (abs) sets.push(...urlParamSets(abs, "redirect_location", "redirect_location"));
    }
    if (body?.params.has("grant_type")) {
      const tok = tokenResponseSet(res, url);
      if (tok) sets.push(tok);
    }

    let oauthErrorHere = false;
    for (const set of sets) {
      const p = set.params;
      const at = (extra: Partial<HarItem>): HarItem => {
        const idp = idpOf(set.url);
        return {
          ...base,
          source: set.source,
          url: set.url,
          ...(set.source !== "redirect_location" && status !== undefined ? { status } : {}),
          ...(idp ? { idp } : {}),
          ...extra,
        } as HarItem;
      };
      const binding: "post" | "redirect" =
        set.source === "form_body" || set.source === "multipart_body" ? "post" : "redirect";

      for (const [param, kind] of [
        ["samlresponse", "saml_response"],
        ["samlrequest", "saml_request"],
      ] as const) {
        const v = p.get(param);
        if (!v) continue;
        const xml = decodeSamlParam(v);
        push(at(xml ? { kind, binding, raw: xml } : { kind, binding, decodeFailed: true }), v);
      }

      for (const [param, kind] of [
        ["id_token", "oidc_id_token"],
        ["access_token", "oauth_access_token"],
      ] as const) {
        const v = p.get(param)?.trim();
        if (!v) continue;
        const jwt = JWT_RE.test(v);
        push(at(jwt ? { kind, jwt, raw: v } : { kind, jwt }), v);
      }

      const code = p.get("code");
      if (code && (p.has("state") || p.has("session_state") || p.has("grant_type") || p.has("iss"))) {
        push(at({ kind: "oauth_authorization_code" }), code);
      }

      const error = p.get("error")?.trim();
      if (
        error &&
        (p.has("error_description") || p.has("state") || p.has("error_uri") ||
          set.source === "token_response" || idpOf(set.url) !== undefined)
      ) {
        const description = p.get("error_description");
        const codes = description ? extractErrorCodes(description) : [];
        oauthErrorHere = true;
        push(
          at({
            kind: "oauth_error",
            raw: error,
            ...(description ? { errorDescription: description } : {}),
            ...(codes.length ? { codes } : {}),
          }),
          `${error}\0${description ?? ""}`,
        );
      }
    }

    const idp = idpOf(url);
    if (idp && !oauthErrorHere) {
      const page = responseText(res, MAX_BODY_SCAN_CHARS);
      let codes: string[] = [];
      if (page && page.mime.includes("html")) {
        codes = extractErrorCodes(page.text);
        if (status === undefined || status < 400) codes = codes.filter((c) => VENDOR_CODE_RE.test(c));
      }
      if ((status !== undefined && status >= 400) || codes.length > 0) {
        push(
          {
            ...base,
            kind: "idp_error_page",
            source: "response",
            url,
            ...(status !== undefined ? { status } : {}),
            idp,
            ...(codes.length ? { codes } : {}),
          },
          `${entryIndex}`,
        );
      }
    }
  });

  return { entriesScanned: entries.length, items };
}
