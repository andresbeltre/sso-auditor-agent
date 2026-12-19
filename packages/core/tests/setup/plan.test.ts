import { describe, it, expect } from "vitest";
import { resolve } from "path";
import { buildPlan, createSession, executeTool, findGuide, parseSpMetadata, normalizeNameIdFormat } from "../../src/index.js";
import type { IntegrationPlan } from "../../src/index.js";
import { readFileSync } from "fs";

const ROOT = resolve(__dirname, "../../../..");
const OKTA_SP = resolve(ROOT, "fixtures/okta/sp-metadata.xml");

const guide = (idp: "entra" | "okta" | "google", p: "saml" | "oidc") => findGuide(idp, p)!;
const text = (plan: IntegrationPlan) => plan.steps.map((s) => `${s.action} ${s.menuPath ?? ""}`).join("\n");

describe("buildPlan", () => {
  it("fills the app's values into the vendor's fields", () => {
    const plan = buildPlan(guide("entra", "saml"), {
      appName: "Payroll",
      spEntityId: "https://payroll.example.com",
      acsUrl: "https://payroll.example.com/saml/acs",
      nameIdFormat: "email",
    });
    expect(plan.ready).toBe(true);
    expect(plan.missing).toEqual([]);
    const t = text(plan);
    expect(t).toContain("Identifier (Entity ID) to exactly https://payroll.example.com");
    expect(t).toContain("Entra ID > Enterprise apps > All applications > Payroll > Single sign-on");
    expect(t).toContain("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress");
    expect(t).not.toContain("{{");
    expect(t).not.toContain("[[");
  });
  it("drops optional sentences whose values are missing, and marks required ones", () => {
    const plan = buildPlan(guide("okta", "saml"), { appName: "X", acsUrl: "https://x.example.com/acs" });
    const t = text(plan);
    expect(t).not.toContain("Attribute Statements, add");
    expect(t).toContain("<Audience URI (SP Entity ID): not given>");
    expect(plan.missing.map((m) => m.field)).toEqual(["spEntityId"]);
    expect(plan.ready).toBe(false);
  });
  it("keeps the console's step order and numbers steps", () => {
    const plan = buildPlan(guide("okta", "saml"), { appName: "X", spEntityId: "https://x", acsUrl: "https://x/acs" });
    expect(plan.steps.map((s) => s.number)).toEqual(plan.steps.map((_, i) => i + 1));
    const finish = plan.steps.findIndex((s) => s.action.includes("Select Finish") || s.action.includes("select Finish"));
    const settings = plan.steps.findIndex((s) => s.action.includes("Single sign-on URL"));
    expect(settings).toBeLessThan(finish);
  });
  it("gives every step a source page", () => {
    for (const g of ["entra-saml", "entra-oidc", "okta-saml", "okta-oidc", "google-saml"]) {
      const [idp, p] = g.split("-") as ["entra", "saml"];
      for (const s of buildPlan(guide(idp, p), {}).steps) expect(s.sourceUrl).toMatch(/^https:\/\//);
    }
  });
  it("reads entity ID, ACS and NameID format from SP metadata", () => {
    const md = parseSpMetadata(readFileSync(OKTA_SP, "utf-8"));
    const plan = buildPlan(guide("google", "saml"), { appName: "App" }, md);
    expect(plan.app.spEntityId).toBe("https://app.example.com");
    expect(plan.app.acsUrl).toBe("https://app.example.com/saml/acs");
    expect(plan.valueSources.spEntityId).toBe("sp-metadata");
    expect(plan.valueSources.appName).toBe("input");
  });
  it("shows client-secret steps only for web OIDC apps", () => {
    const web = buildPlan(guide("entra", "oidc"), { appName: "A", redirectUris: ["https://a.example.com/cb"] });
    const spa = buildPlan(guide("entra", "oidc"), { appName: "A", redirectUris: ["https://a.example.com/cb"], appType: "spa" });
    expect(text(web)).toContain("New client secret");
    expect(text(spa)).not.toContain("New client secret");
    expect(spa.handoff.some((h) => h.secret)).toBe(false);
    expect(web.app.appType).toBe("web");
  });
});

describe("preflight", () => {
  const errors = (p: IntegrationPlan) => p.preflight.filter((f) => f.severity === "error").map((f) => f.message).join("\n");
  it("enforces Okta's no-underscore Single sign-on URL", () => {
    const p = buildPlan(guide("okta", "saml"), { appName: "A", spEntityId: "https://a", acsUrl: "https://a.example.com/saml_acs" });
    expect(errors(p)).toMatch(/underscores/);
    expect(p.ready).toBe(false);
  });
  it("enforces Google's https ACS URL", () => {
    const p = buildPlan(guide("google", "saml"), { appName: "A", spEntityId: "https://a", acsUrl: "http://a.example.com/acs" });
    expect(errors(p)).toMatch(/https/);
  });
  it("catches a trailing-slash entity ID mismatch against SP metadata", () => {
    const md = parseSpMetadata(readFileSync(OKTA_SP, "utf-8"));
    const p = buildPlan(guide("entra", "saml"), { appName: "A", spEntityId: "https://app.example.com/" }, md);
    expect(errors(p)).toMatch(/only by a trailing slash or letter case/);
  });
  it("catches an ACS URL the SP metadata doesn't list", () => {
    const md = parseSpMetadata(readFileSync(OKTA_SP, "utf-8"));
    const p = buildPlan(guide("entra", "saml"), { appName: "A", acsUrl: "https://app.example.com/other" }, md);
    expect(errors(p)).toMatch(/not one of the SP metadata's AssertionConsumerService URLs/);
  });
  it("rejects http redirect URIs except loopback, and fragments", () => {
    const p = buildPlan(guide("entra", "oidc"), {
      appName: "A",
      redirectUris: ["http://localhost:3000/cb", "http://a.example.com/cb", "https://a.example.com/cb#x"],
    });
    const e = errors(p);
    expect(e).not.toMatch(/localhost/);
    expect(e).toMatch(/http:\/\/ on a non-local host/);
    expect(e).toMatch(/#fragment/);
  });
  it("warns on Okta wildcard redirect URIs and relative ones", () => {
    const p = buildPlan(guide("okta", "oidc"), { appName: "A", redirectUris: ["https://*.example.com/cb", "/cb"] });
    expect(p.preflight.some((f) => f.severity === "warning" && /wildcard/.test(f.message))).toBe(true);
    expect(errors(p)).toMatch(/absolute URIs/);
  });
  it("asks for a NameID format when none is given", () => {
    const p = buildPlan(guide("okta", "saml"), { appName: "A", spEntityId: "https://a", acsUrl: "https://a/acs" });
    expect(p.preflight.some((f) => f.field === "nameIdFormat")).toBe(true);
  });
  it("normalizes NameID short names", () => {
    expect(normalizeNameIdFormat("persistent")).toBe("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent");
    expect(normalizeNameIdFormat("urn:x")).toBe("urn:x");
  });
});

describe("plan_integration tool", () => {
  const session = () => createSession({ allowedRoots: null, env: {} });
  it("lists covered pairs with no arguments", async () => {
    const r = await executeTool("plan_integration", {}, { session: session() });
    expect(r.success).toBe(true);
    expect((r as any).data.available.map((a: any) => `${a.idp}/${a.protocol}`)).toEqual([
      "entra/saml", "entra/oidc", "okta/saml", "okta/oidc", "google/saml",
    ]);
  });
  it("refuses pairs without a guide", async () => {
    const r = await executeTool("plan_integration", { idp: "google", protocol: "oidc" }, { session: session() });
    expect(r).toMatchObject({ success: false });
    expect((r as any).error).toMatch(/Covered: entra\/saml/);
  });
  it("reads SP metadata by path and returns its artifact id", async () => {
    const r = await executeTool(
      "plan_integration",
      { idp: "okta", protocol: "saml", app_name: "App", sp_metadata_path: OKTA_SP },
      { session: session() },
    );
    expect(r.success).toBe(true);
    const d = (r as any).data;
    expect(d.app.acsUrl).toBe("https://app.example.com/saml/acs");
    expect(d.sp_metadata_artifact_id).toMatch(/.+/);
  });
  it("refuses SP metadata on an OIDC plan", async () => {
    const r = await executeTool(
      "plan_integration",
      { idp: "okta", protocol: "oidc", sp_metadata_path: OKTA_SP },
      { session: session() },
    );
    expect(r.success).toBe(false);
  });
});
