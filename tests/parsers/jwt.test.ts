import { describe, it, expect } from "vitest";
import { decodeJwt } from "../../src/parsers/jwt.js";

// Build a syntactically correct JWT with fake HS256 signature
function makeJwt(payload: Record<string, unknown>, header = { alg: "RS256", typ: "JWT", kid: "key-2026" }): string {
  const h = Buffer.from(JSON.stringify(header)).toString("base64url");
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${h}.${p}.fakesignature`;
}

const FUTURE_EXP = Math.floor(Date.now() / 1000) + 3600;  // 1 hour from now
const PAST_EXP   = Math.floor(Date.now() / 1000) - 3600;  // 1 hour ago
const NOW_IAT    = Math.floor(Date.now() / 1000) - 60;

describe("decodeJwt — valid token", () => {
  const token = makeJwt({
    iss: "https://login.microsoftonline.com/tenant-abc/v2.0",
    sub: "user-sub-abc123",
    aud: "api://staffbase-app",
    exp: FUTURE_EXP,
    iat: NOW_IAT,
    email: "john.doe@contoso.com",
    name: "John Doe",
    tid: "tenant-abc",
  });

  const result = decodeJwt(token);

  it("decodes without error", () => {
    expect(result.decodeError).toBeNull();
  });

  it("extracts header fields", () => {
    expect(result.header.alg).toBe("RS256");
    expect(result.header.typ).toBe("JWT");
    expect(result.header.kid).toBe("key-2026");
  });

  it("extracts standard claims", () => {
    expect(result.payload.iss).toBe("https://login.microsoftonline.com/tenant-abc/v2.0");
    expect(result.payload.sub).toBe("user-sub-abc123");
    expect(result.payload.aud).toBe("api://staffbase-app");
    expect(result.payload.email).toBe("john.doe@contoso.com");
  });

  it("correctly reports not expired", () => {
    expect(result.isExpired).toBe(false);
  });

  it("produces correct expiresAt Date", () => {
    expect(result.expiresAt).toBeInstanceOf(Date);
    expect(result.expiresAt!.getTime()).toBe(FUTURE_EXP * 1000);
  });
});

describe("decodeJwt — expired token", () => {
  const token = makeJwt({
    iss: "https://login.microsoftonline.com/tenant-abc/v2.0",
    sub: "user-sub-abc123",
    aud: "api://staffbase-app",
    exp: PAST_EXP,
    iat: PAST_EXP - 3600,
  });

  const result = decodeJwt(token);

  it("detects expiry", () => {
    expect(result.isExpired).toBe(true);
  });

  it("still decodes other claims correctly", () => {
    expect(result.payload.iss).toBe("https://login.microsoftonline.com/tenant-abc/v2.0");
  });
});

describe("decodeJwt — edge cases", () => {
  it("returns error for non-JWT input", () => {
    const result = decodeJwt("not.a.jwt.with.too.many.dots");
    expect(result.decodeError).toBeTruthy();
  });

  it("returns error for malformed base64url", () => {
    const result = decodeJwt("!!!.!!!.!!!");
    expect(result.decodeError).toBeTruthy();
  });

  it("maps preferred_username to email when email claim is absent", () => {
    const token = makeJwt({ preferred_username: "jane@example.com", exp: FUTURE_EXP });
    expect(decodeJwt(token).payload.email).toBe("jane@example.com");
  });

  it("handles array audience claim", () => {
    const token = makeJwt({ aud: ["api://app1", "api://app2"], exp: FUTURE_EXP });
    expect(Array.isArray(decodeJwt(token).payload.aud)).toBe(true);
  });
});
