import { parseIdpMetadata, parseSpMetadata } from "../parsers/metadata.js";
import { decodeBase64Saml, parseSamlXml } from "../parsers/saml.js";
import { decodeJwt } from "../parsers/jwt.js";
import { verifyOidc, verifySaml, type OidcDiscovery } from "../setup/verify.js";
import type { VendorIdp } from "../catalog/types.js";
import type { ToolResult } from "./types.js";
import { resolveArtifactInput, type ToolContext, type ToolModule } from "./context.js";

const ARTIFACTS = ["idp_metadata", "sp_metadata", "saml_response", "discovery", "id_token"] as const;
type ArtifactName = (typeof ARTIFACTS)[number];

const ARTIFACT_DESCRIPTIONS: Record<ArtifactName, string> = {
  idp_metadata: "SAML: the IdP metadata XML exported from the IdP console",
  sp_metadata: "SAML: the app's SP metadata XML",
  saml_response: "SAML: the SAML response from a test sign-in (XML or base64; extract_from_har gives one)",
  discovery: "OIDC: the IdP's discovery document ({issuer}/.well-known/openid-configuration) saved as JSON",
  id_token: "OIDC: the ID token (JWT) the app received at a test sign-in",
};

function artifactProps(): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const a of ARTIFACTS) {
    out[`${a}_artifact_id`] = { type: "string", description: `${ARTIFACT_DESCRIPTIONS[a]}: artifact_id from load_artifact` };
    out[`${a}_path`] = { type: "string", description: `${ARTIFACT_DESCRIPTIONS[a]}: absolute path, read locally` };
  }
  return out;
}

function str(v: unknown): string | undefined {
  return typeof v === "string" && v.trim() !== "" ? v.trim() : undefined;
}

async function load(
  name: ArtifactName,
  input: Record<string, unknown>,
  ctx: ToolContext,
): Promise<{ content: string; id: string } | { error: string } | undefined> {
  const id = str(input[`${name}_artifact_id`]);
  const path = str(input[`${name}_path`]);
  if (!id && !path) return undefined;
  const r = await resolveArtifactInput({ artifact_id: id, path }, ctx, "unused");
  if ("error" in r) return { error: `${name}: ${r.error}` };
  return { content: r.content, id: r.artifact.id };
}

export const VERIFY_INTEGRATION_TOOL: ToolModule = {
  definition: {
    name: "verify_integration",
    description:
      "Check that an SSO integration is set up correctly, before and after the first sign-in. Before: pass the IdP metadata (and SP metadata) for SAML, or the discovery document for OIDC, with the values the app uses; it checks endpoints, the signing certificate's dates and that both sides agree on entity ID / ACS URL or issuer. After: also pass the SAML response or ID token from a real test sign-in; it checks status, issuer, audience, destination/recipient, signature presence, NameID format, validity window, or iss/aud/alg/kid/lifetime. Returns pass/fail/warn checks, who fixes each failure, and a verdict (working, ready-to-test, broken, incomplete). Signatures are checked for presence; the app verifies their values.",
    input_schema: {
      type: "object",
      properties: {
        protocol: { type: "string", enum: ["saml", "oidc"], description: "Protocol of the integration" },
        idp: { type: "string", enum: ["entra", "okta", "google", "adfs", "ping"], description: "Identity provider, if known" },
        sp_entity_id: { type: "string", description: "SAML: the SP entity ID the app uses (the expected audience)" },
        acs_url: { type: "string", description: "SAML: the app's ACS URL" },
        name_id_format: { type: "string", description: "SAML: the NameID format the app expects" },
        client_id: { type: "string", description: "OIDC: the app's client ID (the expected audience)" },
        issuer: { type: "string", description: "OIDC: the issuer the app is configured with" },
        ...artifactProps(),
      },
      required: ["protocol"],
    },
  },
  handler: async (input, ctx): Promise<ToolResult> => {
    const protocol = input["protocol"] as "saml" | "oidc";
    const idp = input["idp"] as VendorIdp | undefined;
    const loaded: Partial<Record<ArtifactName, { content: string; id: string }>> = {};
    for (const a of ARTIFACTS) {
      const r = await load(a, input, ctx);
      if (!r) continue;
      if ("error" in r) return { success: false, error: r.error };
      loaded[a] = r;
    }
    const wrong = protocol === "saml"
      ? (["discovery", "id_token"] as const).filter((a) => loaded[a])
      : (["idp_metadata", "sp_metadata", "saml_response"] as const).filter((a) => loaded[a]);
    if (wrong.length > 0) return { success: false, error: `${wrong.join(", ")} don't apply to a ${protocol} check.` };

    const artifactIds = Object.fromEntries(Object.entries(loaded).map(([k, v]) => [`${k}_artifact_id`, v.id]));

    if (protocol === "saml") {
      const raw = loaded.saml_response?.content.trim();
      const xml = raw === undefined ? undefined : raw.startsWith("<") ? raw : decodeBase64Saml(raw);
      const result = verifySaml({
        ...(idp ? { idp } : {}),
        ...(str(input["sp_entity_id"]) ? { expectedSpEntityId: str(input["sp_entity_id"])! } : {}),
        ...(str(input["acs_url"]) ? { expectedAcsUrl: str(input["acs_url"])! } : {}),
        ...(str(input["name_id_format"]) ? { expectedNameIdFormat: str(input["name_id_format"])! } : {}),
        ...(loaded.idp_metadata ? { idpMetadata: parseIdpMetadata(loaded.idp_metadata.content) } : {}),
        ...(loaded.sp_metadata ? { spMetadata: parseSpMetadata(loaded.sp_metadata.content) } : {}),
        ...(xml ? { response: parseSamlXml(xml) } : {}),
      });
      return { success: true, data: { ...result, ...artifactIds } };
    }

    let discovery: OidcDiscovery | undefined;
    if (loaded.discovery) {
      try {
        discovery = JSON.parse(loaded.discovery.content) as OidcDiscovery;
      } catch {
        return { success: false, error: "discovery: the file is not JSON. Save the response of {issuer}/.well-known/openid-configuration as-is." };
      }
    }
    const result = verifyOidc({
      ...(idp ? { idp } : {}),
      ...(str(input["client_id"]) ? { clientId: str(input["client_id"])! } : {}),
      ...(str(input["issuer"]) ? { expectedIssuer: str(input["issuer"])! } : {}),
      ...(discovery ? { discovery } : {}),
      ...(loaded.id_token ? { idToken: decodeJwt(loaded.id_token.content) } : {}),
    });
    return { success: true, data: { ...result, ...artifactIds } };
  },
};
