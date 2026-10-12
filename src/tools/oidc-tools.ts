import { decodeJwt } from "../parsers/jwt.js";
import type { ToolResult } from "./types.js";

export function handleDecodeJwt(input: Record<string, unknown>): ToolResult {
  const token = input["token"];
  if (typeof token !== "string" || !token.trim()) {
    return { success: false, error: "'token' must be a non-empty string" };
  }
  return { success: true, data: decodeJwt(token.trim()) };
}

export function handleValidateOidcClaims(input: Record<string, unknown>): ToolResult {
  const payload = input["payload"];
  if (!payload || typeof payload !== "object") {
    return { success: false, error: "'payload' must be a JWT payload object" };
  }

  const claims = payload as Record<string, unknown>;
  const expectedIssuer = input["expectedIssuer"] as string | undefined;
  const expectedAudience = input["expectedAudience"] as string | undefined;

  const now = Math.floor(Date.now() / 1000);
  const issues: { claim: string; expected: string; actual: string; severity: string }[] = [];

  // ── exp (expiry) ──────────────────────────────────────────────────────────
  if (claims["exp"] === undefined) {
    issues.push({ claim: "exp", expected: "unix timestamp", actual: "missing", severity: "MEDIUM" });
  } else if (typeof claims["exp"] === "number" && now > claims["exp"]) {
    const minutesAgo = Math.ceil((now - claims["exp"]) / 60);
    issues.push({
      claim: "exp",
      expected: `> ${now} (current time)`,
      actual: `${claims["exp"]} (expired ${minutesAgo} min ago)`,
      severity: "HIGH",
    });
  }

  // ── nbf (not before) ─────────────────────────────────────────────────────
  if (typeof claims["nbf"] === "number" && now < claims["nbf"]) {
    const secondsAhead = claims["nbf"] - now;
    issues.push({
      claim: "nbf",
      expected: `<= ${now}`,
      actual: `${claims["nbf"]} (not valid for another ${secondsAhead}s)`,
      severity: "MEDIUM",
    });
  }

  // ── iss (issuer) ──────────────────────────────────────────────────────────
  if (!claims["iss"]) {
    issues.push({ claim: "iss", expected: "issuer URL", actual: "missing", severity: "HIGH" });
  } else if (expectedIssuer && claims["iss"] !== expectedIssuer) {
    issues.push({
      claim: "iss",
      expected: expectedIssuer,
      actual: String(claims["iss"]),
      severity: "CRITICAL",
    });
  }

  // ── aud (audience) ────────────────────────────────────────────────────────
  if (!claims["aud"]) {
    issues.push({ claim: "aud", expected: "audience value", actual: "missing", severity: "HIGH" });
  } else if (expectedAudience) {
    const audList = Array.isArray(claims["aud"])
      ? (claims["aud"] as string[])
      : [String(claims["aud"])];
    if (!audList.includes(expectedAudience)) {
      issues.push({
        claim: "aud",
        expected: expectedAudience,
        actual: audList.join(", "),
        severity: "CRITICAL",
      });
    }
  }

  // ── sub (subject) ─────────────────────────────────────────────────────────
  if (!claims["sub"]) {
    issues.push({ claim: "sub", expected: "user identifier", actual: "missing", severity: "MEDIUM" });
  }

  return {
    success: true,
    data: {
      valid: issues.length === 0,
      issueCount: issues.length,
      issues,
      checkedClaims: {
        iss: claims["iss"] ?? null,
        sub: claims["sub"] ?? null,
        aud: claims["aud"] ?? null,
        exp: claims["exp"] ?? null,
        nbf: claims["nbf"] ?? null,
        iat: claims["iat"] ?? null,
      },
    },
  };
}
