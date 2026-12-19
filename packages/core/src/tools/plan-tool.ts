import { parseSpMetadata } from "../parsers/metadata.js";
import { SETUP_GUIDES, buildPlan, findGuide } from "../setup/index.js";
import type { AppSpec, OidcAppType, SetupProtocol } from "../setup/types.js";
import type { VendorIdp } from "../catalog/types.js";
import type { ToolResult } from "./types.js";
import { resolveArtifactInput, type ToolModule } from "./context.js";

const IDPS = [...new Set(SETUP_GUIDES.map((g) => g.idp))];

function str(v: unknown): string | undefined {
  return typeof v === "string" && v.trim() !== "" ? v.trim() : undefined;
}

function strList(v: unknown): string[] | undefined {
  if (!Array.isArray(v)) return undefined;
  const out = v.filter((x): x is string => typeof x === "string" && x.trim() !== "").map((x) => x.trim());
  return out.length > 0 ? out : undefined;
}

export const PLAN_INTEGRATION_TOOL: ToolModule = {
  definition: {
    name: "plan_integration",
    description:
      "Plan a new SSO integration between an identity provider (IdP) and an app: returns a numbered runbook for the IdP admin (create the app, the exact fields to fill with this app's values, assignment, test), the values the IdP hands back to the app, preflight findings on the app's values (vendor rules such as Okta's no-underscore ACS URL, HTTPS, trailing-slash or entity ID mismatches against SP metadata), and how to verify the result. Each step carries its vendor source page and whether its menu path is confirmed there. Call with no arguments to list the covered IdP and protocol pairs. Pass SP metadata (sp_metadata_path or sp_metadata_artifact_id) to fill entity ID, ACS URL and NameID format from it.",
    input_schema: {
      type: "object",
      properties: {
        idp: { type: "string", enum: IDPS, description: "Identity provider to set up" },
        protocol: { type: "string", enum: ["saml", "oidc"], description: "Protocol the app speaks" },
        app_name: { type: "string", description: "Name for the app in the IdP console" },
        sp_entity_id: { type: "string", description: "SAML: the app's SP entity ID (audience)" },
        acs_url: { type: "string", description: "SAML: the app's Assertion Consumer Service URL" },
        sign_on_url: { type: "string", description: "SAML: the app's sign-on URL (optional)" },
        name_id_format: {
          type: "string",
          description: "SAML: NameID format the app expects: emailAddress, persistent, transient, unspecified, or a URN",
        },
        attributes: { type: "array", items: { type: "string" }, description: "SAML attributes or OIDC claims the app needs" },
        redirect_uris: { type: "array", items: { type: "string" }, description: "OIDC: the app's redirect (callback) URIs" },
        app_type: { type: "string", enum: ["web", "spa", "native"], description: "OIDC: client type (default web)" },
        sp_metadata_artifact_id: { type: "string", description: "SAML: artifact_id of the app's SP metadata (from load_artifact)" },
        sp_metadata_path: { type: "string", description: "SAML: absolute path to the app's SP metadata XML; read locally" },
      },
    },
  },
  handler: async (input, ctx): Promise<ToolResult> => {
    const idp = input["idp"] as VendorIdp | undefined;
    const protocol = input["protocol"] as SetupProtocol | undefined;
    if (!idp || !protocol) {
      return {
        success: true,
        data: {
          available: SETUP_GUIDES.map((g) => ({ idp: g.idp, protocol: g.protocol, title: g.title, sourceUrl: g.sourceUrl })),
          note: "Pass idp and protocol to get a plan. AD FS and Ping setup guides are not written yet; their error catalog still works for diagnosis.",
        },
      };
    }
    const guide = findGuide(idp, protocol);
    if (!guide) {
      const pairs = SETUP_GUIDES.map((g) => `${g.idp}/${g.protocol}`).join(", ");
      return { success: false, error: `No setup guide for ${idp}/${protocol}. Covered: ${pairs}.` };
    }

    const spec: AppSpec = {};
    const set = <K extends keyof AppSpec>(k: K, v: AppSpec[K] | undefined) => {
      if (v !== undefined) spec[k] = v;
    };
    set("appName", str(input["app_name"]));
    set("spEntityId", str(input["sp_entity_id"]));
    set("acsUrl", str(input["acs_url"]));
    set("signOnUrl", str(input["sign_on_url"]));
    set("nameIdFormat", str(input["name_id_format"]));
    set("attributes", strList(input["attributes"]));
    set("redirectUris", strList(input["redirect_uris"]));
    set("appType", input["app_type"] as OidcAppType | undefined);

    let spMetadata;
    let artifactId: string | undefined;
    if (str(input["sp_metadata_artifact_id"]) || str(input["sp_metadata_path"])) {
      if (protocol !== "saml") return { success: false, error: "SP metadata only applies to SAML plans." };
      const r = await resolveArtifactInput(
        { artifact_id: input["sp_metadata_artifact_id"], path: input["sp_metadata_path"] },
        ctx,
        "xml",
      );
      if ("error" in r) return { success: false, error: r.error };
      spMetadata = parseSpMetadata(r.content);
      artifactId = r.artifact.id;
    }

    const plan = buildPlan(guide, spec, spMetadata);
    return { success: true, data: artifactId ? { ...plan, sp_metadata_artifact_id: artifactId } : plan };
  },
};
