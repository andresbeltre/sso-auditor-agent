import { decodeBase64Saml, parseSamlXml } from "../parsers/saml.js";
import { validateTimeConditions } from "../validators/time.js";
import { maskSamlParsed, maskSamlXmlText, removeSignatureValues } from "../masking/shapes.js";
import { resolveArtifactInput, withArtifact, type ToolContext } from "./context.js";
import type { ToolResult } from "./types.js";

export async function handleDecodeSamlAssertion(
  input: Record<string, unknown>,
  ctx: ToolContext,
): Promise<ToolResult> {
  const r = await resolveArtifactInput(input, ctx, "base64");
  if ("error" in r) return { success: false, error: r.error };
  try {
    const xml = decodeBase64Saml(r.content);
    if (!xml.trimStart().startsWith("<")) {
      return { success: false, error: "The input is not base64-encoded SAML XML (the decoded text is not XML)." };
    }
    const derived = ctx.session.addArtifact(xml, { origin: "derived", derivedFrom: r.artifact.id });
    return {
      success: true,
      data: withArtifact(
        {
          source_artifact_id: r.artifact.id,
          xml: ctx.session.maskingEnabled ? maskSamlXmlText(xml, ctx.session.masker) : removeSignatureValues(xml),
          hint: "Pass artifact_id to parse_saml_response to extract structured data",
        },
        { ...r, artifact: derived },
      ),
    };
  } catch (err) {
    return { success: false, error: `Base64 decode failed: ${String(err)}` };
  }
}

export async function handleParseSamlResponse(
  input: Record<string, unknown>,
  ctx: ToolContext,
): Promise<ToolResult> {
  const r = await resolveArtifactInput(input, ctx, "xml");
  if ("error" in r) return { success: false, error: r.error };
  try {
    const xml = r.artifact.type === "saml_assertion_b64" ? decodeBase64Saml(r.content) : r.content;
    const parsed = maskSamlParsed(parseSamlXml(xml), ctx.session.masker);
    return { success: true, data: withArtifact(parsed, r) };
  } catch (err) {
    return { success: false, error: `Parse failed: ${String(err)}` };
  }
}

export function handleValidateSamlConditions(input: Record<string, unknown>): ToolResult {
  const notBefore = typeof input["notBefore"] === "string" ? input["notBefore"] : null;
  const notOnOrAfter =
    typeof input["notOnOrAfter"] === "string" ? input["notOnOrAfter"] : null;
  return { success: true, data: validateTimeConditions(notBefore, notOnOrAfter) };
}
