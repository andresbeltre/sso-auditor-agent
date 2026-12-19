import { describe, it, expect } from "vitest";
import { resolve } from "path";
import { runPlan, runVerify } from "../src/setup-commands.js";

const ROOT = resolve(__dirname, "../../..");
const fx = (p: string) => resolve(ROOT, "fixtures", p);

function capture() {
  const out: string[] = [];
  const err: string[] = [];
  return { io: { out: (s: string) => out.push(s), err: (s: string) => err.push(s) }, out, err };
}

describe("sso-auditor plan", () => {
  it("lists covered integrations with no idp", async () => {
    const c = capture();
    expect(await runPlan({}, c.io)).toBe(0);
    expect(c.out.join("\n")).toContain("okta oidc");
  });
  it("prints a ready runbook and exits 0", async () => {
    const c = capture();
    const code = await runPlan(
      { idp: "okta", protocol: "saml", name: "Payroll", spMetadata: fx("okta/sp-metadata.xml"), nameIdFormat: "email" },
      c.io,
    );
    expect(code).toBe(0);
    const text = c.out.join("\n");
    expect(text).toContain("Audience URI (SP Entity ID) to exactly https://app.example.com");
    expect(text).toContain("Ready:");
  });
  it("exits 2 when the plan is not ready", async () => {
    const c = capture();
    const code = await runPlan({ idp: "okta", protocol: "saml", name: "P", entityId: "https://a", acsUrl: "https://a/saml_acs" }, c.io);
    expect(code).toBe(2);
    expect(c.out.join("\n")).toContain("underscores");
  });
  it("accepts relative paths and prints JSON", async () => {
    const c = capture();
    const rel = resolve(ROOT, "fixtures/okta/sp-metadata.xml").replace(process.cwd() + "/", "");
    expect(await runPlan({ idp: "google", protocol: "saml", name: "P", spMetadata: rel, json: true }, c.io)).toBe(0);
    expect(JSON.parse(c.out.join("")).guide.id).toBe("google-saml");
  });
  it("exits 1 on an uncovered pair", async () => {
    const c = capture();
    expect(await runPlan({ idp: "google", protocol: "oidc" }, c.io)).toBe(1);
  });
});

describe("sso-auditor verify", () => {
  it("exits 2 on a broken integration and names the fix", async () => {
    const c = capture();
    const code = await runVerify(
      {
        protocol: "saml",
        idpMetadata: fx("okta/idp-metadata.xml"),
        samlResponse: fx("okta/saml-response-audience-mismatch.xml"),
        entityId: "https://app.example.com",
      },
      c.io,
    );
    expect(code).toBe(2);
    expect(c.out.join("\n")).toMatch(/Verdict: broken/);
  });
  it("exits 0 for a working OIDC token", async () => {
    const c = capture();
    const code = await runVerify({ protocol: "oidc", idToken: fx("okta/id-token.jwt"), clientId: "0oa4fakeclient7TestAB5d7", json: true }, c.io);
    expect(code).toBe(0);
    expect(JSON.parse(c.out.join("")).verdict).toBe("working");
  });
});
