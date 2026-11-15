import { describe, it, expect } from "vitest";
import { CATALOG, findEntries, extractErrorCodes, detectIdp } from "../../src/catalog/index.js";
import { listCoverage } from "../../src/catalog/coverage.js";
import type { CatalogEntry } from "../../src/catalog/types.js";
import { lookupErrorCode, listKnownCodes, toErrorCodeInfo } from "../../src/validators/error-codes.js";

const U = "urn:oasis:names:tc:SAML:2.0:status:";

describe("findEntries", () => {
  it("finds SAML status URNs", () => {
    expect(findEntries(U + "AuthnFailed")[0]!.idp).toBe("saml");
  });
  it("is case-insensitive and tolerates trailing text", () => {
    const a = findEntries(U + "AuthnFailed")[0];
    expect(findEntries((U + "AuthnFailed").toLowerCase())[0]).toBe(a);
    expect(findEntries(U + "AuthnFailed - extra")[0]).toBe(a);
  });
  it("returns [] for unknown codes", () => {
    expect(findEntries("nope")).toEqual([]);
  });
});

describe("extractErrorCodes", () => {
  it("extracts codes in order, normalising case", () => {
    expect(extractErrorCodes(`Error AADSTS50105: x and E0000004 and ${U}Responder`))
      .toEqual(["AADSTS50105", "E0000004", U + "Responder"]);
    expect(extractErrorCodes("aadsts50105")).toEqual(["AADSTS50105"]);
  });
  it("dedupes", () => {
    expect(extractErrorCodes("AADSTS50105 aadsts50105")).toEqual(["AADSTS50105"]);
  });
});

describe("detectIdp", () => {
  it("detects by URL", () => {
    expect(detectIdp({ url: "https://login.microsoftonline.com/abc/saml2" })).toEqual({ idp: "entra", source: "url" });
    expect(detectIdp({ url: "acme.okta.com/app/x" })).toEqual({ idp: "okta", source: "url" });
    expect(detectIdp({ url: "accounts.google.com/o/saml2/idp" })).toEqual({ idp: "google", source: "url" });
    expect(detectIdp({ url: "https://sts.example.com/adfs/ls/?SAMLRequest=x" })).toEqual({ idp: "adfs", source: "url" });
    expect(detectIdp({ url: "https://auth.pingone.com/env/saml20/idp/sso" })).toEqual({ idp: "ping", source: "url" });
    expect(detectIdp({ url: "https://sso.example.com/idp/SSO.saml2" })).toEqual({ idp: "ping", source: "url" });
  });
  it("detects by code", () => {
    expect(detectIdp({ code: "MSIS7012" })).toEqual({ idp: "adfs", source: "code" });
  });
  it("returns null when unknown", () => {
    expect(detectIdp({ url: "https://app.example.com" })).toBeNull();
  });
});

describe("lookupErrorCode adapter", () => {
  it("returns SAML status info", () => {
    const info = lookupErrorCode(U + "Requester");
    expect(info).not.toBeNull();
    expect(info!.protocol).toBe("saml");
    expect(info!.idp).toBe("saml");
    expect(info!.remediation.length).toBeGreaterThan(0);
    expect(info!.sourceUrl.startsWith("https://docs.oasis-open.org/")).toBe(true);
    expect(listKnownCodes()).toContain(U + "Requester");
    expect(listKnownCodes()).not.toContain("invalid_audience");
  });
  it("flags unconfirmed menu paths", () => {
    const entry: CatalogEntry = {
      code: "X1", codeKind: "vendor-code", idp: "okta", protocol: "both", title: "t", description: "d",
      messagePatterns: [], causes: ["c"], fixSide: "idp", severity: "HIGH",
      fixSteps: [{ side: "idp", action: "Do it", menuPath: "A > B", pathConfirmed: false, note: "x" }],
      solvableFromScreenshot: true, evidenceIfUnsolved: [], sourceUrl: "https://developer.okta.com/", verification: "vendor-docs",
    };
    const info = toErrorCodeInfo(entry);
    expect(info.remediation[0]).toContain("menu path not confirmed");
    expect(info.remediation[0]).toContain("(A > B)");
    expect(info.affectedSystem).toBe("idp");
  });
});

describe("listCoverage", () => {
  it("lists idps in order with counts", () => {
    const r = listCoverage();
    expect(r.idps.map((i) => i.idp)).toEqual(["entra", "okta", "google", "adfs", "ping", "saml"]);
    expect(r.idps.find((i) => i.idp === "saml")!.entryCount).toBe(23);
    expect(r.totals.entries).toBe(CATALOG.length);
  });
});
