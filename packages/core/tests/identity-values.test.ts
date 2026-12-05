import { describe, it, expect } from "vitest";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { executeTool } from "../src/tools/registry.js";
import { createSession } from "../src/session.js";
import { compareValues, compareIdentity } from "../src/validators/value-compare.js";

const FIXTURE = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "fixtures/privacy/saml-response-personal.xml",
);
const mk = () => createSession({ allowedRoots: null, env: {} });

function ok(r: Awaited<ReturnType<typeof executeTool>>): Record<string, any> {
  if (!r.success) throw new Error(r.error);
  return r.data as Record<string, any>;
}

function jwt(payload: Record<string, unknown>): string {
  const b = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${b({ alg: "RS256", typ: "JWT" })}.${b(payload)}.c2lnbmF0dXJlLXZhbHVl`;
}

describe("value comparison", () => {
  it("compareValues", () => {
    expect(compareValues("a@b.com", "a@b.com")).toBe("exact");
    expect(compareValues("Jane@x.com", "jane@x.com")).toBe("case_only");
    expect(compareValues("jane@x.com", " jane@x.com ")).toBe("whitespace_only");
    expect(compareValues("Jane@x.com", " jane@x.com")).toBe("case_and_whitespace");
    expect(compareValues("a", "b")).toBe("different");
  });
  it("compareIdentity", () => {
    expect(compareIdentity("jane@x.com", "jane@y.com")).toBe("same_local_part_different_domain");
    expect(compareIdentity("jane@x.com", "john@x.com")).toBe("different_user_same_domain");
    expect(compareIdentity("jane@x.com", "jane@x.com")).toBe("exact");
  });
});

describe("check_identity_values", () => {
  it("reports NameID case difference without revealing it", async () => {
    const session = mk();
    const d = ok(
      await executeTool(
        "check_identity_values",
        { path: FIXTURE, expectedUser: "jane.doe@contoso.com" },
        { session },
      ),
    );
    const entry = d["expectedUser"].find((e: any) => e.comparedTo === "NameID");
    expect(entry.match).toBe("case_and_whitespace");
    expect(d["nameId"].hasSurroundingWhitespace).toBe(true);
    expect(d["nameId"].hasUppercase).toBe(true);
    const json = JSON.stringify(d);
    expect(json).not.toContain("Jane.Doe");
    expect(json).not.toContain("jane.doe");
  });

  it("finds which attribute feeds NameID", async () => {
    const d = ok(await executeTool("check_identity_values", { path: FIXTURE }, { session: mk() }));
    expect(
      d["nameId"].matchesAttributes.some((m: any) => /emailaddress$/.test(m.attribute)),
    ).toBe(true);
    expect(d["verdicts"].join(" ")).toContain("NameID is fed by attribute");
  });

  it("accepts masked tokens as expected values", async () => {
    const session = mk();
    const parsed = ok(await executeTool("parse_saml_response", { path: FIXTURE }, { session }));
    const attrs = parsed["assertions"][0].attributes as Record<string, string[]>;
    const groupAttr = Object.keys(attrs).find((k) => /groups$/.test(k))!;
    const token = attrs[groupAttr]![0]!;
    expect(token).toMatch(/^group_/);
    const d = ok(
      await executeTool(
        "check_identity_values",
        { path: FIXTURE, expectedGroups: [token, "Payroll"] },
        { session },
      ),
    );
    expect(d["groups"].expected[0].match).toBe("exact");
    expect(d["groups"].expected[1].match).toBe("missing");
    expect(d["groups"].presentCount).toBe(2);
    const json = JSON.stringify(d);
    expect(json).not.toContain("Finance-Admins");
    expect(json).not.toContain("Payroll");
  });

  it("case-only group mismatch", async () => {
    const d = ok(
      await executeTool(
        "check_identity_values",
        { path: FIXTURE, expectedGroups: ["finance-admins"] },
        { session: mk() },
      ),
    );
    expect(d["groups"].expected[0].match).toBe("case_only");
  });

  it("OIDC: compares expectedUser to claims", async () => {
    const d = ok(
      await executeTool(
        "check_identity_values",
        {
          content: jwt({ sub: "00u1abcd", email: "Jane.Doe@contoso.com", groups: ["Finance-Admins"] }),
          expectedUser: "jane.doe@contoso.com",
        },
        { session: mk() },
      ),
    );
    expect(d["protocol"]).toBe("oidc");
    expect(d["expectedUser"].find((e: any) => e.comparedTo === "email").match).toBe("case_only");
    expect(d["privacyNote"]).toBeTruthy();
    expect(JSON.stringify(d)).not.toContain("Jane.Doe");
  });
});
