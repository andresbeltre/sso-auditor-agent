import { describe, it, expect } from "vitest";
import { TOOL_DEFINITIONS, executeTool, AUDIT_METHOD } from "../src/index.js";
import { TOOL_NAMES } from "../src/tools/registry.js";

describe("tool registry", () => {
  it("registers load_artifact", () => {
    expect(TOOL_NAMES).toContain("load_artifact");
  });
  it("keeps the original 10 tools first and in order", () => {
    expect(TOOL_DEFINITIONS.slice(0, 10).map((t) => t.name)).toEqual([
      "decode_saml_assertion", "parse_saml_response", "validate_saml_conditions",
      "parse_idp_metadata", "parse_sp_metadata", "compare_metadata",
      "decode_jwt", "validate_oidc_claims", "lookup_error_code", "generate_diagnosis_report",
    ]);
  });
  it("exposes the 10 original tools followed by module tools", () => {
    expect(TOOL_DEFINITIONS.map((t) => t.name)).toEqual([
      "decode_saml_assertion", "parse_saml_response", "validate_saml_conditions",
      "parse_idp_metadata", "parse_sp_metadata", "compare_metadata",
      "decode_jwt", "validate_oidc_claims", "lookup_error_code", "generate_diagnosis_report",
      "load_artifact", "check_identity_values",
      "triage_error", "collect_evidence_instructions", "extract_from_har",
      "plan_integration", "verify_integration",
    ]);
    expect(TOOL_NAMES).toEqual(TOOL_DEFINITIONS.map((t) => t.name));
  });
  it("keeps definitions provider-neutral", () => {
    for (const t of TOOL_DEFINITIONS) expect(t).not.toHaveProperty("eager_input_streaming");
  });
  it("validates input before running a handler", async () => {
    expect(await executeTool("lookup_error_code", {})).toEqual({
      success: false, error: 'INVALID_INPUT: Missing required field "code" for "lookup_error_code".',
    });
    const ok = await executeTool("lookup_error_code", { code: "AADSTS50105" });
    expect(ok.success).toBe(true);
  });
  it("exports the audit method text", () => {
    expect(AUDIT_METHOD).toContain("## ANALYSIS METHODOLOGY");
    expect(AUDIT_METHOD).toContain("triage_error");
    expect(AUDIT_METHOD).toContain("collect_evidence_instructions");
    expect(AUDIT_METHOD).toContain("extract_from_har");
  });
});
