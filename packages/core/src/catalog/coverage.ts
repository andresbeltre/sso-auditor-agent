import type { CatalogEntry, CodeKind, EvidenceKind, FixSide, IdpId, Protocol, Verification } from "./types.js";
import { CATALOG, IDP_INFO, EVIDENCE } from "./index.js";

export interface CoverageEntry {
  code: string;
  title: string;
  codeKind: CodeKind;
  protocol: Protocol;
  fixSide: FixSide;
  verification: Verification;
  sourceUrl: string;
  fullyConfirmed: boolean;
}

export interface IdpCoverage {
  idp: IdpId;
  name: string;
  protocols: Protocol[];
  entryCount: number;
  verification: Verification;
  verificationCounts: Record<Verification, number>;
  unconfirmedCount: number;
  errorReferenceUrl: string;
  fixtures: string[];
  entries: CoverageEntry[];
}

export interface CoverageReport {
  idps: IdpCoverage[];
  evidence: { kind: EvidenceKind; title: string; sourceUrl: string; verification: Verification }[];
  totals: { entries: number; unconfirmed: number };
}

const ORDER: IdpId[] = ["entra", "okta", "google", "adfs", "ping", "saml"];

function isFullyConfirmed(e: CatalogEntry): boolean {
  return !e.unconfirmed && e.fixSteps.every((s) => s.pathConfirmed);
}

export function listCoverage(): CoverageReport {
  let unconfirmedTotal = 0;
  const idps: IdpCoverage[] = ORDER.map((id) => {
    const info = IDP_INFO[id];
    const entries = CATALOG.filter((e) => e.idp === id);
    const verificationCounts: Record<Verification, number> = { "live-tenant": 0, "vendor-docs": 0 };
    for (const e of entries) verificationCounts[e.verification]++;
    const unconfirmedCount = entries.filter((e) => !isFullyConfirmed(e)).length;
    unconfirmedTotal += unconfirmedCount;
    const allLive = entries.length > 0 && verificationCounts["live-tenant"] === entries.length;
    return {
      idp: id,
      name: info.name,
      protocols: [...info.protocols],
      entryCount: entries.length,
      verification: allLive ? "live-tenant" : "vendor-docs",
      verificationCounts,
      unconfirmedCount,
      errorReferenceUrl: info.errorReferenceUrl,
      fixtures: [...info.fixtures],
      entries: entries.map((e) => ({
        code: e.code,
        title: e.title,
        codeKind: e.codeKind,
        protocol: e.protocol,
        fixSide: e.fixSide,
        verification: e.verification,
        sourceUrl: e.sourceUrl,
        fullyConfirmed: isFullyConfirmed(e),
      })),
    };
  });
  return {
    idps,
    evidence: EVIDENCE.map((e) => ({ kind: e.kind, title: e.title, sourceUrl: e.sourceUrl, verification: e.verification })),
    totals: { entries: CATALOG.length, unconfirmed: unconfirmedTotal },
  };
}
