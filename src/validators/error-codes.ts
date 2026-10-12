import type { Severity, AffectedSystem } from "../agent/types.js";

export interface ErrorCodeInfo {
  protocol: "saml" | "oidc" | "both";
  description: string;
  commonCauses: string[];
  remediation: string[];
  affectedSystem: AffectedSystem;
  severity: Severity;
}

// ── Error code database ───────────────────────────────────────────────────────

const DB: Record<string, ErrorCodeInfo> = {
  // ── Azure AD / Entra ID ──────────────────────────────────────────────────
  AADSTS50105: {
    protocol: "both",
    description: "User is not assigned to a role for the application.",
    commonCauses: [
      "User not added to the enterprise application in Entra ID",
      "User's group not assigned to the application",
      "'Assignment required' is enabled in app Properties",
    ],
    remediation: [
      "Go to Entra ID → Enterprise Applications → [App] → Users and Groups → Add assignment",
      "Or disable 'Assignment required' in Properties if open access is intended",
    ],
    affectedSystem: "idp",
    severity: "HIGH",
  },
  AADSTS700016: {
    protocol: "oidc",
    description: "Application not found in the directory. The client_id may be wrong or the app was deleted.",
    commonCauses: [
      "Client ID belongs to a different tenant",
      "App registration was deleted",
      "Wrong environment (prod vs dev tenant)",
    ],
    remediation: [
      "Verify the client_id in your OIDC config matches the Application (client) ID in Entra ID",
      "Confirm the app registration exists in the correct tenant",
    ],
    affectedSystem: "config",
    severity: "CRITICAL",
  },
  AADSTS70011: {
    protocol: "oidc",
    description: "Invalid scope — the requested scope is not valid for this application.",
    commonCauses: [
      "Scope not exposed via 'Expose an API' in the app registration",
      "API permission not granted or admin consent not given",
    ],
    remediation: [
      "Add the required scope under App Registration → Expose an API",
      "Grant admin consent for the API permission in Enterprise Applications → Permissions",
    ],
    affectedSystem: "config",
    severity: "HIGH",
  },
  AADSTS90002: {
    protocol: "both",
    description: "Tenant not found. The tenant ID or domain in the login URL does not exist.",
    commonCauses: ["Incorrect tenant ID or domain in the SSO/authorization URL"],
    remediation: [
      "Verify the tenant ID (GUID) or domain name in the Entra ID SSO URL",
      "Use /common if multi-tenant, or specific tenant ID for single-tenant apps",
    ],
    affectedSystem: "config",
    severity: "CRITICAL",
  },
  AADSTS50076: {
    protocol: "both",
    description: "Multi-factor authentication is required by a Conditional Access policy.",
    commonCauses: [
      "Conditional Access policy enforces MFA for this user or app",
      "User's MFA registration is incomplete",
    ],
    remediation: [
      "Ensure the user completes MFA registration",
      "Review Conditional Access policies if MFA should not apply to this app",
    ],
    affectedSystem: "idp",
    severity: "MEDIUM",
  },
  AADSTS50079: {
    protocol: "both",
    description: "User must register for multi-factor authentication.",
    commonCauses: ["MFA is required but user has not registered an authenticator"],
    remediation: ["Direct user to https://aka.ms/mfasetup to register MFA"],
    affectedSystem: "idp",
    severity: "HIGH",
  },
  AADSTS500208: {
    protocol: "both",
    description: "Domain is not a verified domain for the tenant.",
    commonCauses: ["UPN suffix doesn't match a verified domain in the tenant"],
    remediation: [
      "Add and verify the user's domain in Entra ID → Custom Domain Names",
      "Or change the user's UPN to use a verified domain",
    ],
    affectedSystem: "idp",
    severity: "HIGH",
  },
  AADSTS50020: {
    protocol: "both",
    description: "User account from identity provider does not exist in the tenant.",
    commonCauses: [
      "Guest user not invited or invitation not accepted",
      "B2B federation misconfigured",
      "UPN mismatch between IdP and Entra ID",
    ],
    remediation: [
      "Invite the user as a guest in Entra ID, or configure B2B federation correctly",
      "Verify UPN matching between the external IdP and Entra ID",
    ],
    affectedSystem: "idp",
    severity: "HIGH",
  },

  // ── Okta ────────────────────────────────────────────────────────────────
  E0000095: {
    protocol: "saml",
    description: "Okta session has expired or does not exist.",
    commonCauses: ["Session timeout", "Cookie cleared or blocked"],
    remediation: ["User must re-authenticate", "Check session duration settings in Okta"],
    affectedSystem: "idp",
    severity: "LOW",
  },

  // ── Generic SAML status codes ────────────────────────────────────────────
  "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed": {
    protocol: "saml",
    description: "The IdP failed to authenticate the user.",
    commonCauses: [
      "Invalid credentials",
      "Account locked or disabled",
      "MFA challenge failed or cancelled",
    ],
    remediation: [
      "Check user account status in the IdP",
      "Verify MFA is properly configured and the user can complete the challenge",
    ],
    affectedSystem: "idp",
    severity: "HIGH",
  },
  "urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext": {
    protocol: "saml",
    description: "The IdP cannot satisfy the requested AuthnContext.",
    commonCauses: [
      "SP requests a specific authn method (e.g. MFA) the IdP cannot satisfy",
      "AuthnContextClassRef in SP request doesn't match IdP capability",
    ],
    remediation: [
      "Remove or relax the AuthnContext requirement in the SP configuration",
      "Ensure the IdP supports the requested AuthnContextClassRef",
    ],
    affectedSystem: "config",
    severity: "HIGH",
  },
  "urn:oasis:names:tc:SAML:2.0:status:Requester": {
    protocol: "saml",
    description: "The SP's AuthnRequest was invalid or could not be processed.",
    commonCauses: [
      "Malformed AuthnRequest XML",
      "Invalid SP entity ID in the request",
      "SP certificate used for signing is not recognized by IdP",
    ],
    remediation: [
      "Validate the AuthnRequest against the SAML schema",
      "Check the SP entity ID matches what is configured in the IdP app",
      "Re-upload the SP signing certificate to the IdP",
    ],
    affectedSystem: "sp",
    severity: "HIGH",
  },
  "urn:oasis:names:tc:SAML:2.0:status:Responder": {
    protocol: "saml",
    description: "The IdP encountered an internal error processing the request.",
    commonCauses: [
      "IdP-side configuration error",
      "Attribute mapping misconfiguration (required attribute has null value)",
      "JIT provisioning failure for the user",
    ],
    remediation: [
      "Check IdP error logs for the specific root cause",
      "Verify all required attribute mappings have valid values for the user",
      "Test with a fully provisioned user to isolate JIT issues",
    ],
    affectedSystem: "idp",
    severity: "HIGH",
  },

  // ── Named SAML issues (not status codes, but common identifiers) ─────────
  invalid_audience: {
    protocol: "saml",
    description: "The assertion audience does not match the SP entity ID.",
    commonCauses: [
      "Wrong SP entity ID configured in the IdP app settings",
      "Wrong environment URL (staging vs production)",
      "Trailing slash or case mismatch in entity IDs",
    ],
    remediation: [
      "Compare the <Audience> in the assertion with the SP entityID in SP metadata",
      "Update the IdP app config with the exact SP entity ID (case-sensitive, exact match)",
      "Check for trailing slashes — 'https://example.com' ≠ 'https://example.com/'",
    ],
    affectedSystem: "idp",
    severity: "CRITICAL",
  },
  invalid_signature: {
    protocol: "saml",
    description: "The SAML assertion or response signature failed verification.",
    commonCauses: [
      "Wrong or outdated IdP certificate on the SP",
      "IdP certificate has expired",
      "XML modified in transit (proxy, load balancer, WAF)",
    ],
    remediation: [
      "Re-download the current IdP certificate from IdP metadata and update the SP",
      "Check if any network proxy is modifying the SAML XML payload",
      "Verify the certificate thumbprint matches between IdP metadata and SP config",
    ],
    affectedSystem: "sp",
    severity: "CRITICAL",
  },
  nameid_format_mismatch: {
    protocol: "saml",
    description: "The NameID format in the assertion does not match what the SP expects.",
    commonCauses: [
      "IdP sends transient NameID but SP requires emailAddress or persistent",
      "NameID format not explicitly configured in the IdP app",
    ],
    remediation: [
      "Configure the IdP app to use the correct NameID format",
      "Common required formats: emailAddress, persistent, unspecified",
      "Check SP documentation for the exact format required",
    ],
    affectedSystem: "idp",
    severity: "HIGH",
  },
};

// ── Public API ────────────────────────────────────────────────────────────────

/** Look up an error code (case-insensitive, partial prefix match for AADSTS codes). */
export function lookupErrorCode(code: string): ErrorCodeInfo | null {
  const trimmed = code.trim();

  // Direct exact match
  if (trimmed in DB) return DB[trimmed]!;

  // Case-insensitive match
  const lower = trimmed.toLowerCase();
  for (const [key, value] of Object.entries(DB)) {
    if (key.toLowerCase() === lower) return value;
    // Partial prefix — "AADSTS50105: The signed-in user..." → "AADSTS50105"
    if (lower.startsWith(key.toLowerCase())) return value;
  }

  return null;
}

export function listKnownCodes(): string[] {
  return Object.keys(DB);
}
