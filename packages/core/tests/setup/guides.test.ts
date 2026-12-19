import { describe, it, expect } from "vitest";
import { SETUP_GUIDES, OFFICIAL_SOURCE_HOSTS } from "../../src/index.js";
import type { AppField } from "../../src/index.js";

const FIELDS: AppField[] = ["appName", "spEntityId", "acsUrl", "signOnUrl", "nameIdFormat", "attributes", "redirectUris", "appType"];

function hostOk(url: string): boolean {
  const u = new URL(url);
  return u.protocol === "https:" && OFFICIAL_SOURCE_HOSTS.includes(u.hostname);
}

describe("setup guide invariants", () => {
  it("has one guide per idp and protocol", () => {
    const ids = SETUP_GUIDES.map((g) => g.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const g of SETUP_GUIDES) expect(g.id).toBe(`${g.idp}-${g.protocol}`);
  });
  for (const g of SETUP_GUIDES) {
    describe(g.id, () => {
      it("cites official vendor pages only", () => {
        expect(hostOk(g.sourceUrl), g.sourceUrl).toBe(true);
        for (const u of g.extraSourceUrls ?? []) expect(hostOk(u), u).toBe(true);
        for (const s of g.steps) if (s.sourceUrl) expect(hostOk(s.sourceUrl), s.sourceUrl).toBe(true);
        for (const r of g.rules) if (r.sourceUrl) expect(hostOk(r.sourceUrl), r.sourceUrl).toBe(true);
      });
      it("labels its verification level", () => {
        expect(g.verification).toMatch(/^(vendor-docs|live-tenant)$/);
      });
      it("explains every unconfirmed menu path", () => {
        for (const s of g.steps) {
          if (!s.pathConfirmed) expect(s.note?.trim().length ?? 0).toBeGreaterThan(0);
          if (!s.menuPath) expect(s.pathConfirmed).toBe(true);
        }
      });
      it("uses only known placeholders, with balanced optional segments", () => {
        for (const s of g.steps) {
          for (const text of [s.action, s.menuPath ?? ""]) {
            for (const m of text.matchAll(/\{\{(\w+)\}\}/g)) expect(FIELDS).toContain(m[1]);
            expect(text.split("[[").length).toBe(text.split("]]").length);
          }
        }
      });
      it("uses every required field in some step", () => {
        const text = g.steps.map((s) => `${s.action} ${s.menuPath ?? ""}`).join(" ");
        for (const f of g.requires) expect(text, f).toContain(`{{${f}}}`);
      });
      it("covers create, configure, assign, handoff and test", () => {
        const phases = new Set(g.steps.map((s) => s.phase));
        for (const p of ["create", "configure", "assign", "handoff", "test"]) expect(phases.has(p as never), p).toBe(true);
      });
      it("hands over at least the IdP identifier and one more value", () => {
        expect(g.handoff.length).toBeGreaterThanOrEqual(2);
      });
    });
  }
});
