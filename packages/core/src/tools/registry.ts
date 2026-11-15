import { handleDecodeSamlAssertion, handleParseSamlResponse, handleValidateSamlConditions } from "./saml-tools.js";
import { handleParseIdpMetadata, handleParseSpMetadata, handleCompareMetadata } from "./metadata-tools.js";
import { handleDecodeJwt, handleValidateOidcClaims } from "./oidc-tools.js";
import { handleLookupErrorCode, handleGenerateDiagnosisReport } from "./report-tool.js";
import { COLLECT_EVIDENCE_TOOL } from "./evidence-tool.js";
import { TRIAGE_ERROR_TOOL } from "./triage-tool.js";
import type { ToolResult, ToolDefinition, ToolHandler, RegisteredTool } from "./types.js";

export type { ToolResult, ToolDefinition };

// ── Handler dispatch map ──────────────────────────────────────────────────────

// One line per module tool; their definitions are appended after the built-in ones.
const MODULE_TOOLS: RegisteredTool[] = [
  TRIAGE_ERROR_TOOL,
  COLLECT_EVIDENCE_TOOL,
];

const HANDLERS: Record<string, ToolHandler> = {
  decode_saml_assertion:     handleDecodeSamlAssertion,
  parse_saml_response:       handleParseSamlResponse,
  validate_saml_conditions:  handleValidateSamlConditions,
  parse_idp_metadata:        handleParseIdpMetadata,
  parse_sp_metadata:         handleParseSpMetadata,
  compare_metadata:          handleCompareMetadata,
  decode_jwt:                handleDecodeJwt,
  validate_oidc_claims:      handleValidateOidcClaims,
  lookup_error_code:         handleLookupErrorCode,
  generate_diagnosis_report: handleGenerateDiagnosisReport,
  ...Object.fromEntries(MODULE_TOOLS.map((t) => [t.definition.name, t.handler])),
};

// ── Tool definitions (provider-neutral tool-use schema) ─────────────────────────────────

export const TOOL_DEFINITIONS: ToolDefinition[] = [
  {
    name: "decode_saml_assertion",
    description:
      "Decode a base64-encoded SAML assertion or response (as sent in SAML HTTP-POST binding) into readable XML. Use this first when the input looks like base64.",
    input_schema: {
      type: "object",
      properties: {
        base64: {
          type: "string",
          description: "The base64-encoded SAML data string",
        },
      },
      required: ["base64"],
    },
  },
  {
    name: "parse_saml_response",
    description:
      "Parse a SAML Response or Assertion XML into a structured object. Extracts: status code, issuer, NameID + format, conditions (NotBefore/NotOnOrAfter), audience, attributes, AuthnContext, and whether the assertion is signed. Always call this before validate_saml_conditions or compare_metadata.",
    input_schema: {
      type: "object",
      properties: {
        xml: {
          type: "string",
          description: "Raw SAML Response or Assertion XML string",
        },
      },
      required: ["xml"],
    },
  },
  {
    name: "validate_saml_conditions",
    description:
      "Check SAML time conditions (NotBefore, NotOnOrAfter) for clock skew and expiry. Returns whether the assertion is currently valid, how many seconds past expiry it is, and specific remediation recommendations.",
    input_schema: {
      type: "object",
      properties: {
        notBefore: {
          type: "string",
          description: "ISO 8601 NotBefore timestamp from the assertion conditions",
        },
        notOnOrAfter: {
          type: "string",
          description: "ISO 8601 NotOnOrAfter timestamp from the assertion conditions",
        },
      },
    },
  },
  {
    name: "parse_idp_metadata",
    description:
      "Parse an IdP metadata XML document. Extracts entity ID, SSO/SLO endpoint URLs and bindings, signing/encryption certificates, and supported NameID formats.",
    input_schema: {
      type: "object",
      properties: {
        xml: {
          type: "string",
          description: "IdP metadata XML string",
        },
      },
      required: ["xml"],
    },
  },
  {
    name: "parse_sp_metadata",
    description:
      "Parse an SP metadata XML document. Extracts entity ID, ACS URL, SLO URL, NameID format requirements, required attributes, and signature requirements.",
    input_schema: {
      type: "object",
      properties: {
        xml: {
          type: "string",
          description: "SP metadata XML string",
        },
      },
      required: ["xml"],
    },
  },
  {
    name: "compare_metadata",
    description:
      "Cross-reference data extracted from a SAML assertion against IdP and SP metadata. Checks: audience vs SP entity ID, NameID format compatibility, destination vs ACS URL, issuer vs IdP entity ID, and assertion signature requirements. Pass values extracted from previous parse_saml_response, parse_idp_metadata, and parse_sp_metadata calls.",
    input_schema: {
      type: "object",
      properties: {
        idpEntityId:            { type: "string", description: "IdP entity ID from IdP metadata" },
        spEntityId:             { type: "string", description: "SP entity ID from SP metadata" },
        assertionIssuer:        { type: "string", description: "Issuer value from the SAML assertion" },
        assertionAudience:      { type: "array", items: { type: "string" }, description: "Audience values from assertion conditions" },
        assertionDestination:   { type: "string", description: "Destination URL from assertion SubjectConfirmationData" },
        idpNameIdFormats:       { type: "array", items: { type: "string" }, description: "NameID formats supported by IdP" },
        spNameIdFormats:        { type: "array", items: { type: "string" }, description: "NameID formats required by SP" },
        assertionNameIdFormat:  { type: "string", description: "NameID format used in the assertion" },
        spAcsUrl:               { type: "string", description: "SP AssertionConsumerService URL" },
        spWantsSignedAssertions:{ type: "boolean", description: "Whether SP metadata has WantAssertionsSigned=true" },
        assertionIsSigned:      { type: "boolean", description: "Whether the assertion has a Signature element" },
      },
    },
  },
  {
    name: "decode_jwt",
    description:
      "Decode a JWT token (access token, ID token) without verifying the signature. Returns the header (alg, kid), payload (all claims including iss, sub, aud, exp, iat), expiry status, and any decode errors.",
    input_schema: {
      type: "object",
      properties: {
        token: {
          type: "string",
          description: "The JWT string (header.payload.signature)",
        },
      },
      required: ["token"],
    },
  },
  {
    name: "validate_oidc_claims",
    description:
      "Validate standard OIDC claims in a decoded JWT payload. Checks: expiry (exp), not-before (nbf), issuer (iss) against expected, audience (aud) against expected, and presence of required claims.",
    input_schema: {
      type: "object",
      properties: {
        payload: {
          type: "object",
          description: "The decoded JWT payload object (from decode_jwt)",
        },
        expectedIssuer: {
          type: "string",
          description: "Expected issuer URL (e.g. https://login.microsoftonline.com/tenant/v2.0)",
        },
        expectedAudience: {
          type: "string",
          description: "Expected audience value (e.g. api://my-app or client_id)",
        },
      },
      required: ["payload"],
    },
  },
  {
    name: "lookup_error_code",
    description:
      "Look up a known SSO error code (Entra ID AADSTS codes, Okta, Google Workspace, AD FS and Ping error codes, and SAML status URNs) and return its description, common causes, and remediation steps.",
    input_schema: {
      type: "object",
      properties: {
        code: {
          type: "string",
          description: "The error code to look up (e.g. 'AADSTS50105', 'urn:oasis:names:tc:SAML:2.0:status:AuthnFailed')",
        },
        idp: {
          type: "string",
          enum: ["entra", "okta", "google", "adfs", "ping"],
          description: "The identity provider that showed the error, if known. Standard OAuth codes such as invalid_client are used by several IdPs; pass this to get that IdP's entry first.",
        },
      },
      required: ["code"],
    },
  },
  {
    name: "generate_diagnosis_report",
    description:
      "Generate the final structured diagnosis report. Call this when you have identified all issues. This signals the end of the analysis. Sort issues by severity (CRITICAL first). Each issue must have a title, detail explanation, affected system (idp/sp/config/network/unknown), and specific remediation steps.",
    input_schema: {
      type: "object",
      properties: {
        summary: {
          type: "string",
          description: "2-3 sentence summary of the overall diagnosis and root cause",
        },
        protocol: {
          type: "string",
          enum: ["saml", "oidc", "unknown"],
          description: "The protocol being audited",
        },
        issues: {
          type: "array",
          description: "List of identified issues",
          items: {
            type: "object",
            properties: {
              severity:       { type: "string", enum: ["CRITICAL", "HIGH", "MEDIUM", "LOW"] },
              title:          { type: "string", description: "Short issue title (under 60 chars)" },
              detail:         { type: "string", description: "Full explanation of the issue and its impact" },
              affectedSystem: { type: "string", enum: ["idp", "sp", "config", "network", "unknown"] },
              remediation:    { type: "array", items: { type: "string" }, description: "Ordered list of fix steps" },
            },
            required: ["severity", "title", "detail", "affectedSystem", "remediation"],
          },
        },
      },
      required: ["summary", "protocol", "issues"],
    },
  },
  ...MODULE_TOOLS.map((t) => t.definition),
];

// ── Input validation ──────────────────────────────────────────────────────────

type JsonSchemaProp = { type?: string; enum?: unknown[] };

function jsonType(value: unknown): string {
  if (Array.isArray(value)) return "array";
  if (value === null) return "null";
  return typeof value === "number" && Number.isInteger(value) ? "integer" : typeof value;
}

/**
 * Check a tool input against the top level of the tool's input_schema:
 * required keys present, declared types and enums respected.
 * Returns an error message, or null when the input is valid.
 */
export function validateToolInput(name: string, input: unknown): string | null {
  const tool = TOOL_DEFINITIONS.find((t) => t.name === name);
  if (!tool) return null; // executeTool reports unknown tools
  if (jsonType(input) !== "object") {
    return `Input for "${name}" must be a JSON object.`;
  }
  const obj = input as Record<string, unknown>;
  const schema = tool.input_schema;
  for (const key of schema.required ?? []) {
    if (obj[key] === undefined) return `Missing required field "${key}" for "${name}".`;
  }
  const props = (schema.properties ?? {}) as Record<string, JsonSchemaProp>;
  for (const [key, value] of Object.entries(obj)) {
    const prop = props[key];
    if (!prop || value === undefined) continue;
    const actual = jsonType(value);
    if (prop.type && actual !== prop.type && !(prop.type === "number" && actual === "integer")) {
      return `Field "${key}" for "${name}" must be ${prop.type}, got ${actual}.`;
    }
    if (prop.enum && !prop.enum.includes(value)) {
      return `Field "${key}" for "${name}" must be one of ${prop.enum.join(", ")}.`;
    }
  }
  return null;
}

// ── Executor ──────────────────────────────────────────────────────────────────

/**
 * Execute a tool by name with the input from Claude's tool_use block.
 * Never throws — errors are returned as { success: false, error }.
 */
export async function executeTool(
  name: string,
  input: unknown
): Promise<ToolResult> {
  const handler = HANDLERS[name];
  if (!handler) {
    return { success: false, error: `Unknown tool: "${name}". Available: ${Object.keys(HANDLERS).join(", ")}` };
  }
  const invalid = validateToolInput(name, input);
  if (invalid) {
    return { success: false, error: `INVALID_INPUT: ${invalid}` };
  }
  try {
    return await handler(input as Record<string, unknown>);
  } catch (err) {
    return { success: false, error: `Tool "${name}" threw: ${String(err)}` };
  }
}

export const TOOL_NAMES = Object.keys(HANDLERS) as (keyof typeof HANDLERS)[];
