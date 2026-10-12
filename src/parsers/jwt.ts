// ── Result types ──────────────────────────────────────────────────────────────

export interface JwtHeader {
  alg: string | null;
  typ: string | null;
  kid: string | null;
  [key: string]: unknown;
}

export interface JwtPayload {
  iss: string | null;    // issuer
  sub: string | null;    // subject
  aud: string | string[] | null; // audience
  exp: number | null;    // expiry (unix)
  iat: number | null;    // issued at (unix)
  nbf: number | null;    // not before (unix)
  email: string | null;
  name: string | null;
  [key: string]: unknown;
}

export interface DecodedJwt {
  header: JwtHeader;
  payload: JwtPayload;
  isExpired: boolean;
  isNotYetValid: boolean;
  expiresAt: Date | null;
  issuedAt: Date | null;
  notValidBefore: Date | null;
  rawToken: string;
  decodeError: string | null;
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function parseBase64urlJson(segment: string): Record<string, unknown> {
  const json = Buffer.from(segment, "base64url").toString("utf-8");
  return JSON.parse(json) as Record<string, unknown>;
}

function unixToDate(ts: unknown): Date | null {
  if (typeof ts !== "number") return null;
  return new Date(ts * 1000);
}

// ── Public API ────────────────────────────────────────────────────────────────

/**
 * Decode a JWT without verifying its signature.
 * Returns structured header + payload + time-based validity checks.
 * Never throws — errors surface in `decodeError`.
 */
export function decodeJwt(token: string): DecodedJwt {
  const now = Date.now();
  const rawToken = token.trim();

  const parts = rawToken.split(".");
  if (parts.length !== 3) {
    return {
      header: { alg: null, typ: null, kid: null },
      payload: { iss: null, sub: null, aud: null, exp: null, iat: null, nbf: null, email: null, name: null },
      isExpired: false,
      isNotYetValid: false,
      expiresAt: null,
      issuedAt: null,
      notValidBefore: null,
      rawToken,
      decodeError: `Expected 3 JWT segments (header.payload.signature), got ${parts.length}`,
    };
  }

  let rawHeader: Record<string, unknown>;
  let rawPayload: Record<string, unknown>;

  try {
    rawHeader = parseBase64urlJson(parts[0]!);
  } catch (err) {
    return {
      header: { alg: null, typ: null, kid: null },
      payload: { iss: null, sub: null, aud: null, exp: null, iat: null, nbf: null, email: null, name: null },
      isExpired: false,
      isNotYetValid: false,
      expiresAt: null,
      issuedAt: null,
      notValidBefore: null,
      rawToken,
      decodeError: `JWT header decode failed: ${String(err)}`,
    };
  }

  try {
    rawPayload = parseBase64urlJson(parts[1]!);
  } catch (err) {
    return {
      header: {
        alg: (rawHeader["alg"] as string | undefined) ?? null,
        typ: (rawHeader["typ"] as string | undefined) ?? null,
        kid: (rawHeader["kid"] as string | undefined) ?? null,
        ...rawHeader,
      },
      payload: { iss: null, sub: null, aud: null, exp: null, iat: null, nbf: null, email: null, name: null },
      isExpired: false,
      isNotYetValid: false,
      expiresAt: null,
      issuedAt: null,
      notValidBefore: null,
      rawToken,
      decodeError: `JWT payload decode failed: ${String(err)}`,
    };
  }

  const exp = typeof rawPayload["exp"] === "number" ? rawPayload["exp"] : null;
  const iat = typeof rawPayload["iat"] === "number" ? rawPayload["iat"] : null;
  const nbf = typeof rawPayload["nbf"] === "number" ? rawPayload["nbf"] : null;

  const expiresAt = unixToDate(exp);
  const issuedAt = unixToDate(iat);
  const notValidBefore = unixToDate(nbf);

  const isExpired = exp !== null && now > exp * 1000;
  const isNotYetValid = nbf !== null && now < nbf * 1000;

  const header: JwtHeader = {
    alg: (rawHeader["alg"] as string | undefined) ?? null,
    typ: (rawHeader["typ"] as string | undefined) ?? null,
    kid: (rawHeader["kid"] as string | undefined) ?? null,
    ...rawHeader,
  };

  const payload: JwtPayload = {
    iss: (rawPayload["iss"] as string | undefined) ?? null,
    sub: (rawPayload["sub"] as string | undefined) ?? null,
    aud: (rawPayload["aud"] as string | string[] | undefined) ?? null,
    exp,
    iat,
    nbf,
    email: (rawPayload["email"] as string | undefined) ??
           (rawPayload["preferred_username"] as string | undefined) ??
           (rawPayload["upn"] as string | undefined) ?? null,
    name: (rawPayload["name"] as string | undefined) ?? null,
    ...rawPayload,
  };

  return {
    header,
    payload,
    isExpired,
    isNotYetValid,
    expiresAt,
    issuedAt,
    notValidBefore,
    rawToken,
    decodeError: null,
  };
}
