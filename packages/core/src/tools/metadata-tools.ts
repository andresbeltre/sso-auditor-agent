import { parseIdpMetadata, parseSpMetadata } from "../parsers/metadata.js";
import type { Severity } from "../types.js";
import { resolveArtifactInput, withArtifact, type ToolContext } from "./context.js";
import type { ToolResult } from "./types.js";

export async function handleParseIdpMetadata(
  input: Record<string, unknown>,
  ctx: ToolContext,
): Promise<ToolResult> {
  const r = await resolveArtifactInput(input, ctx, "xml");
  if ("error" in r) return { success: false, error: r.error };
  return { success: true, data: withArtifact(parseIdpMetadata(r.content), r) };
}

export async function handleParseSpMetadata(
  input: Record<string, unknown>,
  ctx: ToolContext,
): Promise<ToolResult> {
  const r = await resolveArtifactInput(input, ctx, "xml");
  if ("error" in r) return { success: false, error: r.error };
  return { success: true, data: withArtifact(parseSpMetadata(r.content), r) };
}

// ── compare_metadata ──────────────────────────────────────────────────────────

interface ComparisonCheck {
  check: string;
  passed: boolean;
  severity: Severity;
  detail: string;
}

export function handleCompareMetadata(input: Record<string, unknown>): ToolResult {
  const {
    idpEntityId,
    spEntityId,
    assertionIssuer,
    assertionAudience,
    assertionDestination,
    idpNameIdFormats,
    spNameIdFormats,
    assertionNameIdFormat,
    spAcsUrl,
    spWantsSignedAssertions,
    assertionIsSigned,
  } = input as {
    idpEntityId?: string;
    spEntityId?: string;
    assertionIssuer?: string;
    assertionAudience?: string[];
    assertionDestination?: string;
    idpNameIdFormats?: string[];
    spNameIdFormats?: string[];
    assertionNameIdFormat?: string;
    spAcsUrl?: string;
    spWantsSignedAssertions?: boolean;
    assertionIsSigned?: boolean;
  };

  const checks: ComparisonCheck[] = [];

  // ── Check 1: Assertion issuer vs IdP entity ID ───────────────────────────
  if (assertionIssuer && idpEntityId) {
    const passed = assertionIssuer.trim() === idpEntityId.trim();
    checks.push({
      check: "Assertion issuer matches IdP entity ID",
      passed,
      severity: passed ? "LOW" : "CRITICAL",
      detail: passed
        ? `Issuer "${assertionIssuer}" matches IdP entity ID ✓`
        : `MISMATCH: assertion issuer "${assertionIssuer}" ≠ IdP entity ID "${idpEntityId}"`,
    });
  }

  // ── Check 2: Assertion audience vs SP entity ID ──────────────────────────
  if (assertionAudience !== undefined && spEntityId) {
    const audiences = Array.isArray(assertionAudience)
      ? assertionAudience
      : [assertionAudience];
    const passed = audiences.some((a) => a.trim() === spEntityId.trim());
    checks.push({
      check: "Assertion audience matches SP entity ID",
      passed,
      severity: passed ? "LOW" : "CRITICAL",
      detail: passed
        ? `Audience "${spEntityId}" found in assertion ✓`
        : `MISMATCH: SP entity ID "${spEntityId}" not in assertion audiences: [${audiences.join(", ")}]. ` +
          `Check for trailing slash or case differences.`,
    });
  }

  // ── Check 3: Assertion destination vs SP ACS URL ─────────────────────────
  if (assertionDestination && spAcsUrl) {
    const passed = assertionDestination.trim() === spAcsUrl.trim();
    checks.push({
      check: "Assertion destination matches SP ACS URL",
      passed,
      severity: passed ? "LOW" : "HIGH",
      detail: passed
        ? `Destination "${assertionDestination}" matches SP ACS URL ✓`
        : `MISMATCH: assertion destination "${assertionDestination}" ≠ SP ACS URL "${spAcsUrl}"`,
    });
  }

  // ── Check 4: NameID format compatibility ─────────────────────────────────
  if (assertionNameIdFormat && spNameIdFormats?.length) {
    const passed = spNameIdFormats.some(
      (f) => f.trim() === assertionNameIdFormat.trim()
    );
    checks.push({
      check: "NameID format compatible with SP requirements",
      passed,
      severity: passed ? "LOW" : "HIGH",
      detail: passed
        ? `NameID format "${assertionNameIdFormat}" is accepted by SP ✓`
        : `MISMATCH: SP accepts [${spNameIdFormats.join(", ")}] but assertion uses "${assertionNameIdFormat}"`,
    });
  }

  // ── Check 5: IdP supports SP's required NameID format ───────────────────
  if (spNameIdFormats?.length && idpNameIdFormats?.length) {
    const supported = spNameIdFormats.filter((f) => idpNameIdFormats.includes(f));
    const passed = supported.length > 0;
    checks.push({
      check: "IdP supports at least one SP NameID format",
      passed,
      severity: passed ? "LOW" : "HIGH",
      detail: passed
        ? `IdP supports: [${supported.join(", ")}] ✓`
        : `IdP supports [${idpNameIdFormats.join(", ")}] but SP requires [${spNameIdFormats.join(", ")}] — no overlap`,
    });
  }

  // ── Check 6: Assertion signature ─────────────────────────────────────────
  if (spWantsSignedAssertions !== undefined && assertionIsSigned !== undefined) {
    const passed = !spWantsSignedAssertions || assertionIsSigned;
    checks.push({
      check: "Assertion signature satisfies SP requirement",
      passed,
      severity: passed ? "LOW" : "CRITICAL",
      detail: passed
        ? spWantsSignedAssertions
          ? "SP requires signed assertions — assertion is signed ✓"
          : "SP does not require assertion signing ✓"
        : "SP has WantAssertionsSigned=true but the assertion is unsigned",
    });
  }

  return {
    success: true,
    data: {
      checks,
      passedCount: checks.filter((c) => c.passed).length,
      failedCount: checks.filter((c) => !c.passed).length,
      failedChecks: checks.filter((c) => !c.passed),
    },
  };
}
