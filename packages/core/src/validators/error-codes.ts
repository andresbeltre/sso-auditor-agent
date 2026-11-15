import type { Severity, AffectedSystem } from "../types.js";
import type { CatalogEntry, FixSide, IdpId, Protocol, Verification } from "../catalog/types.js";
import { CATALOG, findEntries } from "../catalog/index.js";

export interface ErrorCodeInfo {
  protocol: Protocol;
  description: string;
  commonCauses: string[];
  remediation: string[];
  affectedSystem: AffectedSystem;
  severity: Severity;
  code: string;
  idp: IdpId;
  title: string;
  fixSide: FixSide;
  sourceUrl: string;
  verification: Verification;
  unconfirmed?: string;
}

const AFFECTED: Record<FixSide, AffectedSystem> = {
  idp: "idp",
  sp: "sp",
  network: "network",
  "idp-or-sp": "config",
  user: "unknown",
};

/** Pure adapter from a catalog entry to the legacy ErrorCodeInfo shape. */
export function toErrorCodeInfo(entry: CatalogEntry): ErrorCodeInfo {
  const info: ErrorCodeInfo = {
    protocol: entry.protocol,
    description: entry.description,
    commonCauses: [...entry.causes],
    remediation: entry.fixSteps.map((s) => {
      let line = s.action;
      if (s.menuPath) line += ` (${s.menuPath})`;
      if (!s.pathConfirmed) line += ` [menu path not confirmed in vendor docs: ${s.note ?? "no detail recorded"}]`;
      return line;
    }),
    affectedSystem: AFFECTED[entry.fixSide],
    severity: entry.severity,
    code: entry.code,
    idp: entry.idp,
    title: entry.title,
    fixSide: entry.fixSide,
    sourceUrl: entry.sourceUrl,
    verification: entry.verification,
  };
  if (entry.unconfirmed !== undefined) info.unconfirmed = entry.unconfirmed;
  return info;
}

/** Look up an error code (case-insensitive; tolerates trailing message text after the code). */
export function lookupErrorCode(code: string, idp?: IdpId): ErrorCodeInfo | null {
  let hits = findEntries(code, idp);
  // With a known IdP, never return another IdP's steps for a generic (OAuth / message-only) code.
  if (idp) hits = hits.filter((e) => (e.codeKind !== "oauth-error" && e.codeKind !== "message-only") || e.idp === idp || e.idp === "saml");
  const entry = hits[0];
  return entry ? toErrorCodeInfo(entry) : null;
}

/** IdPs that have a catalog entry for this code (any kind), in catalog order. */
export function idpsWithCode(code: string): IdpId[] {
  return [...new Set(findEntries(code).map((e) => e.idp))];
}

export function listKnownCodes(): string[] {
  return [...new Set(CATALOG.map((e) => e.code))];
}
