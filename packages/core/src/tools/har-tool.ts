import { XMLParser } from "fast-xml-parser";
import { ArtifactLoadError } from "../artifacts/files.js";
import type { AuditSession } from "../session.js";
import type { StoredArtifact } from "../artifacts/store.js";
import { extractFromHarText, maskHarUrl, HarParseError, type HarItem } from "../har/extract.js";
import { looksLikeHar } from "../har/detect.js";
import { summarizeArtifact } from "./summaries.js";
import type { ToolModule } from "./context.js";
import type { ToolResult } from "./types.js";

export const HAR_DROPPED_NOTE =
  "Cookies, Authorization and all other headers, requests unrelated to sign-in, and response bodies were dropped on this machine. Authorization codes, opaque and refresh tokens, code verifiers and client secrets are never stored or shown.";

/** What to capture when a HAR holds no sign-in traffic. Generic: no browser menu paths. */
export const HAR_CAPTURE_TIPS: readonly string[] = [
  "Open the browser's developer tools on the Network tab before starting the sign-in, and turn on the option that keeps the log across page loads (Chrome and Edge: Preserve log; Firefox: Persist Logs).",
  "Start signed out (a private window works) and reproduce the whole sign-in from the application's login page until the error appears.",
  "Make sure the export includes request bodies: the SAMLResponse and form_post tokens travel in POST bodies.",
  "Then call extract_from_har again with the new file's absolute path. For step-by-step export instructions for your browser, call collect_evidence_instructions with your browser.",
];

const HINTS: Record<HarItem["kind"], string> = {
  saml_response: "Pass artifact_id to parse_saml_response, then validate_saml_conditions; check_identity_values compares the NameID with the expected user.",
  saml_request: "SAML AuthnRequest: compare issuer and AssertionConsumerServiceURL with the SP and IdP metadata (compare_metadata).",
  oidc_id_token: "Pass artifact_id to decode_jwt and validate_oidc_claims.",
  oauth_access_token: "Pass artifact_id to decode_jwt.",
  oauth_authorization_code: "An authorization code was issued; the IdP side of the sign-in succeeded up to this point.",
  oauth_error: "Pass the codes (or the error) to triage_error or lookup_error_code. The free-text description is not shown because it can name the user.",
  idp_error_page: "Pass the codes to triage_error or lookup_error_code; the status code shows where the flow stopped.",
};

const NEEDS_ARTIFACT: ReadonlySet<HarItem["kind"]> = new Set([
  "saml_response",
  "saml_request",
  "oidc_id_token",
  "oauth_access_token",
]);
const NOT_STORED_HINT = "Present in the HAR but not stored (opaque or undecodable value); no other tool can read it.";

const xmlParser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  removeNSPrefix: true,
  parseAttributeValue: false,
  trimValues: true,
  processEntities: true,
});

type Obj = Record<string, unknown>;
const asObj = (v: unknown): Obj | undefined =>
  v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : undefined;
const textOf = (v: unknown): string | undefined => {
  if (typeof v === "string") return v;
  const o = asObj(v);
  return o && typeof o["#text"] === "string" ? o["#text"] : undefined;
};

/** Structural fields of a SAML AuthnRequest (no personal values; a Subject is only flagged). */
export function summarizeAuthnRequest(xml: string): Record<string, unknown> {
  let doc: Obj | undefined;
  try {
    doc = asObj(xmlParser.parse(xml));
  } catch {
    doc = undefined;
  }
  const req = asObj(doc?.["AuthnRequest"]) ?? asObj(doc?.["LogoutRequest"]);
  if (!req) return { note: "Decoded SAML message is not an AuthnRequest; content not shown." };
  const attr = (k: string) => (typeof req[`@_${k}`] === "string" ? (req[`@_${k}`] as string) : undefined);
  const urlAttr = (k: string) => {
    const v = attr(k);
    return v === undefined ? undefined : maskHarUrl(v);
  };
  const policy = asObj(req["NameIDPolicy"]);
  const rac = asObj(req["RequestedAuthnContext"]);
  const refs = rac?.["AuthnContextClassRef"];
  return {
    kind: doc?.["AuthnRequest"] ? "AuthnRequest" : "LogoutRequest",
    issuer: textOf(req["Issuer"]),
    destination: urlAttr("Destination"),
    assertionConsumerServiceURL: urlAttr("AssertionConsumerServiceURL"),
    protocolBinding: attr("ProtocolBinding"),
    issueInstant: attr("IssueInstant"),
    forceAuthn: attr("ForceAuthn"),
    isPassive: attr("IsPassive"),
    nameIdPolicyFormat: typeof policy?.["@_Format"] === "string" ? policy["@_Format"] : undefined,
    requestedAuthnContext: (Array.isArray(refs) ? refs : refs !== undefined ? [refs] : []).map(textOf).filter(Boolean),
    hasSubject: req["Subject"] !== undefined,
  };
}

function itemSummary(item: HarItem, stored: StoredArtifact | undefined, session: AuditSession): Record<string, unknown> {
  const m = session.masker;
  switch (item.kind) {
    case "saml_request":
      return item.raw ? summarizeAuthnRequest(item.raw) : { note: "Present but could not be decoded." };
    case "saml_response":
      if (!stored) return { note: "Present but could not be decoded." };
      return summarizeArtifact(stored, m);
    case "oidc_id_token":
    case "oauth_access_token":
      if (!stored) return { format: "opaque", note: "Opaque token: not stored and not shown." };
      return summarizeArtifact(stored, m);
    case "oauth_authorization_code":
      return { note: "Authorization code present (a one-time credential): not stored and not shown." };
    case "oauth_error":
      return {
        ...(stored ? summarizeArtifact(stored, m) : {}),
        codes: item.codes ?? [],
        hasDescription: item.errorDescription !== undefined,
        ...(item.silent
          ? { silent: true, note: "The authorize request used prompt=none (silent sign-in); this error is often expected and followed by an interactive sign-in." }
          : {}),
      };
    case "idp_error_page":
      return { codes: item.codes ?? [], note: "Response body not shown; only catalog error codes found in it." };
  }
}

export async function extractFromHar(
  session: AuditSession,
  input: { path?: unknown; artifact_id?: unknown },
): Promise<ToolResult> {
  const given = (v: unknown): v is string => typeof v === "string" && v.trim() !== "";
  const hasPath = given(input.path);
  const hasId = given(input.artifact_id);
  if (hasPath === hasId) return { success: false, error: 'Provide exactly one of "path" or "artifact_id".' };

  let text: string;
  let sourceId: string | undefined;
  if (hasId) {
    const a = session.getArtifact(input.artifact_id as string);
    if (!a) {
      return {
        success: false,
        error: `Unknown artifact_id "${String(input.artifact_id)}". Artifact ids only last while this server or CLI run is alive; pass the HAR file's absolute path instead.`,
      };
    }
    if (!looksLikeHar(a.content)) {
      return { success: false, error: `Artifact "${a.id}" is not a HAR capture (no log.entries).` };
    }
    text = a.content;
    sourceId = a.id;
  } else {
    try {
      text = await session.readHarFile(input.path as string);
    } catch (err) {
      if (err instanceof ArtifactLoadError) return { success: false, error: err.message };
      throw err;
    }
  }

  let extraction;
  try {
    extraction = extractFromHarText(text);
  } catch (err) {
    if (err instanceof HarParseError) return { success: false, error: `Cannot read HAR: ${err.message}` };
    throw err;
  }

  const source = hasId ? { source_artifact_id: sourceId } : { path: input.path as string };
  if (extraction.items.length === 0) {
    return {
      success: true,
      data: {
        ...source,
        entriesScanned: extraction.entriesScanned,
        found: 0,
        message:
          "No SAML or OIDC/OAuth sign-in traffic was found in this HAR (no SAMLRequest/SAMLResponse, tokens, authorization codes, OAuth errors or IdP error pages). The capture probably started after the sign-in, or did not keep the log across redirects.",
        whatToCapture: HAR_CAPTURE_TIPS,
        dropped: HAR_DROPPED_NOTE,
      },
    };
  }

  const extracted = extraction.items.map((item) => {
    const stored =
      item.raw !== undefined
        ? session.addArtifact(item.raw, {
            origin: "derived",
            ...(sourceId !== undefined ? { derivedFrom: sourceId } : {}),
            ...(item.kind === "oauth_error" ? { type: "error_code" as const } : {}),
            ...(item.kind === "oidc_id_token" || item.kind === "oauth_access_token" ? { type: "jwt_token" as const } : {}),
          })
        : undefined;
    let summary: Record<string, unknown>;
    try {
      summary = itemSummary(item, stored, session);
    } catch {
      summary = { note: "Could not summarize this item; pass artifact_id to a parse tool." };
    }
    return {
      ...(stored ? { artifact_id: stored.id } : {}),
      type: item.kind,
      source: item.source,
      ...(item.binding ? { binding: item.binding } : {}),
      harEntry: item.entryIndex,
      ...(item.timestamp !== undefined ? { timestamp: item.timestamp } : {}),
      ...(item.method !== undefined ? { method: item.method } : {}),
      url: maskHarUrl(item.url),
      ...(item.status !== undefined ? { status: item.status } : {}),
      ...(item.idp ? { idp: item.idp } : {}),
      summary,
      hint: stored || !NEEDS_ARTIFACT.has(item.kind) ? HINTS[item.kind] : NOT_STORED_HINT,
    };
  });

  return {
    success: true,
    data: {
      ...source,
      entriesScanned: extraction.entriesScanned,
      found: extracted.length,
      ...(extraction.truncated
        ? {
            truncated: true,
            truncatedNote: "The item or size limit was reached; later sign-in items in this HAR were skipped. Capture a shorter session.",
          }
        : {}),
      extracted,
      dropped: HAR_DROPPED_NOTE,
    },
  };
}

export const EXTRACT_FROM_HAR_TOOL: ToolModule = {
  definition: {
    name: "extract_from_har",
    description:
      "Extract the SSO parts of a browser HAR capture locally: SAMLRequest/SAMLResponse (POST bodies or redirect query strings, including DEFLATE), id_token/access_token/code in fragments, queries, bodies and token responses, OAuth error redirects, and IdP error pages (URL, status, error codes). Cookies, Authorization and other headers, unrelated requests and response bodies are dropped and never returned. Each extracted item comes back as an artifact_id with its type, timestamp, masked URL and a masked summary; pass the ids to the other tools.",
    input_schema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Absolute path to a local .har file (max 100 MB). Read locally; the HAR is never sent to the AI.",
        },
        artifact_id: {
          type: "string",
          description: "Id of a HAR already loaded with load_artifact (files up to 10 MB).",
        },
      },
    },
  },
  handler: (input, ctx) => extractFromHar(ctx.session, input),
};
