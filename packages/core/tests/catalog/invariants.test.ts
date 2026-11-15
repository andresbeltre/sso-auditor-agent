import { describe, it, expect } from "vitest";
import { CATALOG, EVIDENCE, IDP_INFO } from "../../src/catalog/index.js";
import { listKnownCodes } from "../../src/validators/error-codes.js";
import { OFFICIAL_SOURCE_HOSTS } from "../../src/catalog/types.js";

function hostOk(url: string): boolean {
  const u = new URL(url);
  return u.protocol === "https:" && OFFICIAL_SOURCE_HOSTS.includes(u.hostname);
}

describe("catalog invariants", () => {
  for (const e of CATALOG) {
    it(`${e.idp} ${e.code}`, () => {
      expect(hostOk(e.sourceUrl), e.sourceUrl).toBe(true);
      expect(e.verification).toMatch(/^(vendor-docs|live-tenant)$/);
      expect(e.causes.length).toBeGreaterThanOrEqual(1);
      expect(e.fixSteps.length).toBeGreaterThanOrEqual(1);
      for (const s of e.fixSteps) {
        if (s.pathConfirmed === false) expect(s.note?.trim().length ?? 0).toBeGreaterThan(0);
        if (!s.menuPath) expect(s.pathConfirmed).toBe(true);
        if (s.sourceUrl) expect(hostOk(s.sourceUrl), s.sourceUrl).toBe(true);
      }
      for (const p of e.messagePatterns) expect(p).toBe(p.toLowerCase());
      if (e.codeKind === "message-only") expect(e.code).toMatch(/^(entra|okta|google|adfs|ping):msg:[a-z0-9-]+$/);
      if (EVIDENCE.length > 0) {
        for (const k of e.evidenceIfUnsolved) expect(EVIDENCE.some((x) => x.kind === k), k).toBe(true);
      }
    });
  }
  it("has no duplicate idp+code (including aliases)", () => {
    const seen = new Set<string>();
    for (const e of CATALOG) {
      for (const c of [e.code, ...(e.aliases ?? [])]) {
        const key = `${e.idp}|${c.toLowerCase()}`;
        expect(seen.has(key), key).toBe(false);
        seen.add(key);
      }
    }
  });
  it("codes shared by more than one IdP are exactly the allow-list", () => {
    const owners = new Map<string, Set<string>>();
    for (const e of CATALOG) {
      for (const c of [e.code, ...(e.aliases ?? [])]) {
        const k = c.toLowerCase();
        if (!owners.has(k)) owners.set(k, new Set());
        owners.get(k)!.add(e.idp);
      }
    }
    const shared = [...owners].filter(([, s]) => s.size > 1).map(([k]) => k).sort();
    expect(shared).toEqual(["invalid_client", "invalid_grant"]);
  });
  it("listKnownCodes has no duplicates", () => {
    const codes = listKnownCodes();
    expect(codes.length).toBe(new Set(codes).size);
  });
  for (const info of Object.values(IDP_INFO)) {
    it(`IdP ${info.idp} errorReferenceUrl is official`, () => {
      expect(hostOk(info.errorReferenceUrl), info.errorReferenceUrl).toBe(true);
    });
  }
  it("Ping errorReferenceUrl points at the service-related errors page", () => {
    expect(IDP_INFO.ping.errorReferenceUrl).toBe("https://docs.pingidentity.com/pingfederate/12.3/administrators_reference_guide/pf_resolv_service_rel_errors.html");
  });
  for (const ev of EVIDENCE) {
    it(`evidence ${ev.kind}`, () => {
      expect(hostOk(ev.sourceUrl)).toBe(true);
      for (const u of ev.extraSourceUrls ?? []) expect(hostOk(u)).toBe(true);
      expect(ev.verification).toMatch(/^(vendor-docs|live-tenant)$/);
      expect(ev.steps.length).toBeGreaterThanOrEqual(2);
    });
  }
});
