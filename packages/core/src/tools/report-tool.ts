import { lookupErrorCode, idpsWithCode } from "../validators/error-codes.js";
import type { DiagnosisIssue, DiagnosisReport, AffectedSystem, Severity } from "../types.js";
import type { ToolResult } from "./types.js";
import type { VendorIdp } from "../catalog/types.js";

export function handleLookupErrorCode(input: Record<string, unknown>): ToolResult {
  const code = input["code"];
  if (typeof code !== "string" || !code.trim()) {
    return { success: false, error: "'code' must be a non-empty string" };
  }

  const idpRaw = input["idp"];
  const IDPS: readonly VendorIdp[] = ["entra", "okta", "google", "adfs", "ping"];
  if (idpRaw !== undefined && !(typeof idpRaw === "string" && (IDPS as readonly string[]).includes(idpRaw))) {
    return { success: false, error: "'idp' must be one of entra, okta, google, adfs, ping" };
  }
  const info = lookupErrorCode(code.trim(), idpRaw as VendorIdp | undefined);
  const owners = !info && idpRaw !== undefined ? idpsWithCode(code.trim()) : [];
  if (!info && owners.length > 0) {
    return {
      success: true,
      data: {
        found: false,
        code: code.trim(),
        message: `The catalog has no ${idpRaw as string} entry for "${code.trim()}". Entries exist for ${owners.join(", ")}, but they are not returned because their steps apply to those IdPs.`,
        hint: "Check this IdP's own error reference documentation.",
      },
    };
  }
  if (!info) {
    return {
      success: true,
      data: {
        found: false,
        code: code.trim(),
        message: `No entry found for "${code.trim()}". This may be an uncommon or IdP-specific code.`,
        hint: "Try searching the vendor's error reference documentation directly.",
      },
    };
  }

  return { success: true, data: { found: true, ...info } };
}

export function handleGenerateDiagnosisReport(
  input: Record<string, unknown>
): ToolResult {
  const rawIssues = input["issues"];
  const summary = input["summary"];
  const protocol = input["protocol"];

  if (!Array.isArray(rawIssues)) {
    return { success: false, error: "'issues' must be an array" };
  }
  if (typeof summary !== "string") {
    return { success: false, error: "'summary' must be a string" };
  }

  const VALID_SEVERITIES = new Set<string>(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);
  const VALID_SYSTEMS = new Set<string>(["idp", "sp", "network", "config", "unknown"]);

  const issues: DiagnosisIssue[] = rawIssues.map((raw, i) => {
    if (typeof raw !== "object" || raw === null) {
      throw new Error(`Issue at index ${i} must be an object`);
    }
    const r = raw as Record<string, unknown>;
    const severity = VALID_SEVERITIES.has(String(r["severity"]))
      ? (String(r["severity"]) as Severity)
      : "MEDIUM";
    const affectedSystem = VALID_SYSTEMS.has(String(r["affectedSystem"]))
      ? (String(r["affectedSystem"]) as AffectedSystem)
      : "unknown";

    return {
      severity,
      title: String(r["title"] ?? "Untitled issue"),
      detail: String(r["detail"] ?? ""),
      affectedSystem,
      remediation: Array.isArray(r["remediation"])
        ? r["remediation"].map(String)
        : [],
    };
  });

  // Sort by severity
  const ORDER: Record<Severity, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  issues.sort((a, b) => ORDER[a.severity] - ORDER[b.severity]);

  const report: DiagnosisReport = {
    summary: summary,
    protocol:
      protocol === "saml" || protocol === "oidc" ? protocol : "unknown",
    issues,
    toolCallsUsed: [],   // filled in by the agent loop
    rawFindings: {},     // filled in by the agent loop
  };

  return { success: true, data: report };
}
