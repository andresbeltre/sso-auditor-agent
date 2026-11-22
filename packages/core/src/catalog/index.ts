import type { CatalogEntry, EvidenceInstructions, EvidenceKind, IdpId, VendorIdp } from "./types.js";
import { IDP_INFO } from "./idps.js";
import { EVIDENCE } from "./evidence.js";
import { SAML_ENTRIES } from "./saml.js";
import { ENTRA_ENTRIES } from "./entra.js";
import { OKTA_ENTRIES } from "./okta.js";
import { GOOGLE_ENTRIES } from "./google.js";
import { ADFS_ENTRIES } from "./adfs.js";
import { PING_ENTRIES } from "./ping.js";

export { IDP_INFO } from "./idps.js";
export { EVIDENCE } from "./evidence.js";

export const CATALOG: readonly CatalogEntry[] = [
  ...ENTRA_ENTRIES,
  ...OKTA_ENTRIES,
  ...GOOGLE_ENTRIES,
  ...ADFS_ENTRIES,
  ...PING_ENTRIES,
  ...SAML_ENTRIES,
];

const VENDOR_IDPS: VendorIdp[] = ["entra", "okta", "google", "adfs", "ping"];
const URN_RE = /urn:oasis:names:tc:SAML:2\.0:status:[A-Za-z]+/gi;
const EVENT_RE = /\bEvent(?:\s+ID)?:?\s*(\d{3,4})\b/gi;

function rank(entry: CatalogEntry, idp?: IdpId): number {
  if (idp && entry.idp === idp) return 0;
  if (entry.idp === "saml") return 1;
  return 2;
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Entries whose code or alias equals the input (case-insensitive), or whose code is followed by a non-word char. */
export function findEntries(code: string, idp?: IdpId): CatalogEntry[] {
  const input = code.trim().toLowerCase();
  if (!input) return [];
  const hits: CatalogEntry[] = [];
  for (const e of CATALOG) {
    const keys = [e.code, ...(e.aliases ?? [])].map((k) => k.toLowerCase());
    const match = keys.some((k) => {
      if (input === k) return true;
      if (!input.startsWith(k)) return false;
      return /\W/.test(input.charAt(k.length));
    });
    if (match) hits.push(e);
  }
  return hits
    .map((e, i) => ({ e, i }))
    .sort((a, b) => rank(a.e, idp) - rank(b.e, idp) || a.i - b.i)
    .map((x) => x.e);
}

function normaliseCode(c: string): string {
  if (/^(AADSTS|MSIS)\d+$/i.test(c) || /^E0000\d{3}$/i.test(c)) return c.toUpperCase();
  return c;
}

/** Error codes found in free text, in order of appearance, deduped. */
export function extractErrorCodes(text: string): string[] {
  const found: { index: number; code: string }[] = [];

  for (const info of Object.values(IDP_INFO)) {
    if (!info.codePattern) continue;
    const flags = info.codePattern.flags.includes("g") ? info.codePattern.flags : info.codePattern.flags + "g";
    const re = new RegExp(info.codePattern.source, flags);
    for (const m of text.matchAll(re)) found.push({ index: m.index ?? 0, code: normaliseCode(m[0]) });
  }

  for (const m of text.matchAll(URN_RE)) {
    const canonical = CATALOG.find((e) => e.code.toLowerCase() === m[0].toLowerCase());
    found.push({ index: m.index ?? 0, code: canonical ? canonical.code : m[0] });
  }

  // AD FS event IDs ("Event 364", "Event ID: 364"): only when the catalog has that event.
  for (const m of text.matchAll(EVENT_RE)) {
    const code = `Event ${m[1]}`;
    if (CATALOG.some((e) => e.code === code)) found.push({ index: m.index ?? 0, code });
  }

  const seenKeys = new Set<string>();
  for (const e of CATALOG) {
    if (e.codeKind !== "oauth-error" && e.codeKind !== "vendor-code") continue;
    for (const k of [e.code, ...(e.aliases ?? [])]) {
      const key = k.toLowerCase();
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);
      const re = new RegExp(`(?<![\\w])${escapeRe(k)}(?![\\w])`, "gi");
      for (const m of text.matchAll(re)) found.push({ index: m.index ?? 0, code: normaliseCode(e.code) });
    }
  }

  found.sort((a, b) => a.index - b.index);
  const out: string[] = [];
  const seen = new Set<string>();
  for (const f of found) {
    const key = f.code.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f.code);
  }
  return out;
}

/** Entries whose messagePatterns appear in the text, ranked by longest matched pattern. */
export function matchMessage(text: string, idp?: IdpId): CatalogEntry[] {
  const lower = text.toLowerCase();
  const scored: { e: CatalogEntry; len: number; i: number }[] = [];
  CATALOG.forEach((e, i) => {
    if (idp && e.idp !== idp && e.idp !== "saml") return;
    let len = 0;
    for (const p of e.messagePatterns) {
      if (p && lower.includes(p) && p.length > len) len = p.length;
    }
    if (len > 0) scored.push({ e, len, i });
  });
  return scored.sort((a, b) => b.len - a.len || a.i - b.i).map((x) => x.e);
}

function hostMatches(host: string, suffix: string): boolean {
  const s = suffix.toLowerCase();
  if (s.startsWith(".")) return host.endsWith(s) || host === s.slice(1);
  return host === s || host.endsWith("." + s);
}

function detectByCode(code: string | undefined): VendorIdp | null {
  if (!code) return null;
  for (const id of VENDOR_IDPS) {
    const re = IDP_INFO[id].codePattern;
    if (re && new RegExp(re.source, re.flags.replace("g", "")).test(code)) return id;
  }
  return null;
}

/** The vendor whose codePattern matches the whole (trimmed) code, e.g. "AADSTS70011" -> entra. */
export function vendorOfCode(code: string): VendorIdp | null {
  const c = code.trim();
  for (const id of VENDOR_IDPS) {
    const re = IDP_INFO[id].codePattern;
    if (re && new RegExp(`^(?:${re.source})$`, re.flags.replace("g", "")).test(c)) return id;
  }
  return null;
}

/** Detect the IdP from a URL (host suffix, then path hint) or an error code. */
export function detectIdp(facts: { url?: string; code?: string }): { idp: VendorIdp; source: "url" | "code" } | null {
  const raw = facts.url?.trim();
  if (raw) {
    let parsed: URL | null = null;
    try {
      parsed = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`);
    } catch {
      parsed = null;
    }
    if (parsed) {
      const host = parsed.hostname.toLowerCase();
      for (const id of VENDOR_IDPS) {
        if (IDP_INFO[id].hostSuffixes.some((s) => hostMatches(host, s))) return { idp: id, source: "url" };
      }
      const path = parsed.pathname.toLowerCase();
      for (const id of VENDOR_IDPS) {
        if (IDP_INFO[id].pathHints.some((h) => path.includes(h.toLowerCase()))) return { idp: id, source: "url" };
      }
    }
  }
  const byCode = detectByCode(facts.code);
  return byCode ? { idp: byCode, source: "code" } : null;
}

export function getEvidence(kind: EvidenceKind): EvidenceInstructions | undefined {
  return EVIDENCE.find((e) => e.kind === kind);
}
