export type InputType =
  | "saml_assertion_b64"   // base64-encoded SAML assertion
  | "saml_response_xml"    // raw SAML response XML
  | "idp_metadata_xml"     // IdP metadata XML
  | "sp_metadata_xml"      // SP metadata XML
  | "jwt_token"            // OIDC/JWT access or ID token
  | "error_code"           // SSO error code string (e.g. "AADSTS50105")
  | "unknown";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type AffectedSystem = "idp" | "sp" | "network" | "config" | "unknown";

export interface DiagnosisIssue {
  severity: Severity;
  title: string;
  detail: string;
  affectedSystem: AffectedSystem;
  remediation: string[];
}

export interface DiagnosisReport {
  summary: string;
  protocol: "saml" | "oidc" | "unknown";
  issues: DiagnosisIssue[];
  toolCallsUsed: string[];
  rawFindings: Record<string, unknown>;
}
