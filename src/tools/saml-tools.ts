import { decodeBase64Saml, parseSamlXml } from "../parsers/saml.js";
import { validateTimeConditions } from "../validators/time.js";
import type { ToolResult } from "./types.js";

export function handleDecodeSamlAssertion(input: Record<string, unknown>): ToolResult {
  const base64 = input["base64"];
  if (typeof base64 !== "string" || !base64.trim()) {
    return { success: false, error: "'base64' must be a non-empty string" };
  }
  try {
    const xml = decodeBase64Saml(base64);
    return {
      success: true,
      data: {
        xml,
        hint: "Pass the xml field to parse_saml_response to extract structured data",
      },
    };
  } catch (err) {
    return { success: false, error: `Base64 decode failed: ${String(err)}` };
  }
}

export function handleParseSamlResponse(input: Record<string, unknown>): ToolResult {
  const xml = input["xml"];
  if (typeof xml !== "string" || !xml.trim()) {
    return { success: false, error: "'xml' must be a non-empty string" };
  }
  try {
    return { success: true, data: parseSamlXml(xml) };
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
