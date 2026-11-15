import { decodeJwt } from "../parsers/jwt.js";
import { maskClaims, maskDecodedJwt } from "../masking/shapes.js";
import { PASTED_NOTE, resolveArtifactInput, withArtifact, type ResolvedInput, type ToolContext } from "./context.js";
import type { ToolResult } from "./types.js";

export async function handleDecodeJwt(
  input: Record<string, unknown>,
  ctx: ToolContext,
): Promise<ToolResult> {
  const r = await resolveArtifactInput(input, ctx, "token");
  if ("error" in r) return { success: false, error: r.error };
  const decoded = maskDecodedJwt(decodeJwt(r.content.trim()), ctx.session.masker);
  return { success: true, data: withArtifact(decoded, r) };
}

export async function handleValidateOidcClaims(
  input: Record<string, unknown>,
  ctx: ToolContext,
): Promise<ToolResult> {
  const m = ctx.session.masker;
  const given = input["payload"];
  let resolved: ResolvedInput;
  let payload: unknown;
  if (given !== null && typeof given === "object" && !Array.isArray(given)) {
    if (input["artifact_id"] !== undefined || input["path"] !== undefined) {
      return { success: false, error: 'Provide exactly one of "artifact_id", "path" or "payload".' };
    }
    const artifact = ctx.session.addArtifact(JSON.stringify(given), { origin: "pasted" });
    resolved = { content: artifact.content, artifact, pasted: true };
    payload = given;
  } else {
    const r = await resolveArtifactInput(input, ctx, "payload");
    if ("error" in r) return { success: false, error: r.error };
    resolved = r;
    const decoded = decodeJwt(r.content.trim());
    if (decoded.decodeError !== null) {
      return { success: false, error: `Artifact is not a decodable JWT: ${decoded.decodeError.split(": ")[0]}` };
    }
    payload = decoded.payload;
  }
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
      issues: issues.map((i) => ({ ...i, expected: m.text(i.expected), actual: m.text(i.actual) })),
      checkedClaims: maskClaims(
        {
          iss: claims["iss"] ?? null,
          sub: claims["sub"] ?? null,
          aud: claims["aud"] ?? null,
          exp: claims["exp"] ?? null,
          nbf: claims["nbf"] ?? null,
          iat: claims["iat"] ?? null,
        },
        m,
      ),
      artifact_id: resolved.artifact.id,
      ...(resolved.pasted ? { privacyNote: PASTED_NOTE } : {}),
    },
  };
}
