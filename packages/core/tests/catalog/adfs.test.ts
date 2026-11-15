import { describe, it, expect } from "vitest";
import { ADFS_ENTRIES } from "../../src/catalog/adfs.js";
import { findEntries, matchMessage } from "../../src/catalog/index.js";

describe("ADFS catalog", () => {
  it("has 8-15 entries, all idp adfs", () => {
    expect(ADFS_ENTRIES.length).toBeGreaterThanOrEqual(8);
    expect(ADFS_ENTRIES.length).toBeLessThanOrEqual(15);
    for (const e of ADFS_ENTRIES) expect(e.idp).toBe("adfs");
  });

  it.each([
    "MSIS7012", "MSIS7042", "MSIS7007", "MSIS7065", "MSIS5015", "MSIS9224",
    "Event 364", "Event 441", "Event 249", "Event 315", "Event 316", "Event 385", "Event 387", "Event 389",
  ])("finds %s first for adfs", (code) => {
    expect(findEntries(code, "adfs")[0]!.code).toBe(code);
  });

  it("resolves Event ID alias and lowercase MSIS codes", () => {
    expect(findEntries("Event ID 364", "adfs")[0]!.code).toBe("Event 364");
    expect(findEntries("msis7012", "adfs")[0]!.code).toBe("MSIS7012");
  });

  it("uses event-id kind for events and vendor-code for MSIS", () => {
    for (const e of ADFS_ENTRIES) {
      if (/^MSIS\d+$/.test(e.code)) expect(e.codeKind).toBe("vendor-code");
      if (/^Event \d+$/.test(e.code)) expect(e.codeKind).toBe("event-id");
    }
  });

  it("matches the message-only entry from realistic text", () => {
    const e = matchMessage("Error: Unknown Auth method was requested by the sign-in request", "adfs")[0];
    expect(e?.code).toBe("adfs:msg:unknown-auth-method");
  });

  it("matches loop detection text", () => {
    const text = "MSIS7042: The same client browser session has made '6' requests in the last '20' seconds. Contact your administrator for details.";
    expect(matchMessage(text, "adfs")[0]!.code).toBe("MSIS7042");
  });
});
