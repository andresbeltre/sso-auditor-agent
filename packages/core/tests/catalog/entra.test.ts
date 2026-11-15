import { describe, it, expect } from "vitest";
import { ENTRA_ENTRIES } from "../../src/catalog/entra.js";
import { findEntries, matchMessage } from "../../src/catalog/index.js";

const MUST = [
  "AADSTS50105", "AADSTS700016", "AADSTS50011", "AADSTS75011", "AADSTS50020", "AADSTS53003",
  "AADSTS50076", "AADSTS50126", "AADSTS65001", "AADSTS7000215", "AADSTS50034", "AADSTS50057",
  "AADSTS90072", "AADSTS750054", "AADSTS50107", "AADSTS50008", "AADSTS90094", "AADSTS50053", "AADSTS50055",
];

describe("entra catalog", () => {
  it("has 20-30 entries, all entra", () => {
    expect(ENTRA_ENTRIES.length).toBeGreaterThanOrEqual(20);
    expect(ENTRA_ENTRIES.length).toBeLessThanOrEqual(30);
    for (const e of ENTRA_ENTRIES) expect(e.idp).toBe("entra");
  });
  it.each(MUST)("finds %s", (code) => {
    expect(findEntries(code, "entra")[0]!.code).toBe(code);
  });
  it("finds a code followed by message text", () => {
    expect(findEntries("AADSTS50105: The signed in user", "entra")[0]!.code).toBe("AADSTS50105");
  });
  it("does not rank 70001 for generic not-found-in-directory text", () => {
    const hits = matchMessage("Application with identifier 'abc' was not found in the directory", "entra");
    expect(hits[0]?.code).not.toBe("AADSTS70001");
  });
  it("ranks 700016 and 53003 from message text", () => {
    expect(matchMessage("The application wasn't found in the directory/tenant", "entra")[0]!.code).toBe("AADSTS700016");
    expect(matchMessage("Access has been blocked by Conditional Access policies", "entra")[0]!.code).toBe("AADSTS53003");
  });
  it("matches message text", () => {
    expect(matchMessage("The signed in user is not assigned to a role for the application", "entra")[0]!.code).toBe("AADSTS50105");
    expect(matchMessage("The reply URL does not match the reply URLs configured for the application", "entra")[0]!.code).toBe("AADSTS50011");
  });
});
