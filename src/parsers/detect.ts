import type { InputType } from "../agent/types.js";

/**
 * Heuristically detect the type of an SSO artifact from raw string input.
 * Order matters: more specific checks run first.
 */
export function detectInputType(raw: string): InputType {
  const trimmed = raw.trim();

  // ── JWT: header.payload.signature (base64url, no padding) ────────────────
  if (/^[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]*$/.test(trimmed)) {
    try {
      const headerJson = Buffer.from(trimmed.split(".")[0]!, "base64url").toString("utf-8");
      const header = JSON.parse(headerJson) as Record<string, unknown>;
      if (header["alg"] || header["typ"] === "JWT") return "jwt_token";
    } catch {
      // not a JWT header — fall through
    }
  }

  // ── XML-based ─────────────────────────────────────────────────────────────
  if (trimmed.startsWith("<")) {
    if (/IDPSSODescriptor/i.test(trimmed)) return "idp_metadata_xml";
    if (/SPSSODescriptor/i.test(trimmed)) return "sp_metadata_xml";
    // Anything else that starts with < and looks like SAML XML
    return "saml_response_xml";
  }

  // ── Base64-encoded SAML (SAML HTTP-POST binding) ──────────────────────────
  if (/^[A-Za-z0-9+/\s]+=*$/.test(trimmed) && trimmed.replace(/\s/g, "").length > 100) {
    try {
      const decoded = Buffer.from(trimmed.replace(/\s/g, ""), "base64").toString("utf-8");
      if (decoded.trim().startsWith("<")) return "saml_assertion_b64";
    } catch {
      // not valid base64 — fall through
    }
  }

  // ── Short token-like strings = likely an SSO error code ──────────────────
  if (trimmed.length < 150 && !/\n/.test(trimmed)) return "error_code";

  return "unknown";
}
