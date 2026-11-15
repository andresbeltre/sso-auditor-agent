import { EVIDENCE } from "../catalog/evidence.js";
import { IDP_INFO } from "../catalog/idps.js";
import type { EvidenceInstructions, EvidenceKind, VendorIdp } from "../catalog/types.js";
import type { ToolResult } from "./types.js";
import type { ToolModule } from "./context.js";

export type Browser = "chrome" | "firefox" | "edge" | "safari" | "other";

const HAR_KINDS: Record<Browser, EvidenceKind> = {
  chrome: "har-chrome",
  firefox: "har-firefox",
  edge: "har-edge",
  safari: "har-safari",
  other: "har-chrome",
};

/** HAR instruction kind for a browser (chrome, other and undefined map to har-chrome). */
export function harKindFor(browser?: Browser): EvidenceKind {
  return browser ? HAR_KINDS[browser] : "har-chrome";
}

/** Pick the evidence instructions to show for the given kind, IdP and browser. */
export function evidenceFor(opts: {
  kind?: EvidenceKind | undefined;
  idp?: VendorIdp | "unknown" | undefined;
  browser?: Browser | undefined;
}): EvidenceInstructions[] {
  const kinds: EvidenceKind[] = [];
  if (opts.kind) {
    kinds.push(opts.kind);
  } else if (opts.idp && opts.idp !== "unknown") {
    const log = IDP_INFO[opts.idp].logEvidence;
    if (log) kinds.push(log);
    kinds.push("saml-tracer", harKindFor(opts.browser));
  } else if (opts.idp === "unknown" || opts.browser) {
    // IdP unknown (explicitly, or absent with a browser given): generic captures only.
    kinds.push("saml-tracer", harKindFor(opts.browser));
  }
  return kinds.flatMap((k) => EVIDENCE.filter((e) => e.kind === k));
}

const KINDS: EvidenceKind[] = EVIDENCE.map((e) => e.kind);

export const COLLECT_EVIDENCE_TOOL: ToolModule = {
  definition: {
    name: "collect_evidence_instructions",
    description:
      "Return step-by-step instructions (from vendor documentation) telling an IT admin how to capture evidence after a failed SSO login: a SAML trace, a HAR file for their browser, or the IdP's own logs. Pass `kind` for one specific item, or `idp` and/or `browser` for the relevant set. With no input, lists the available instructions. Instructions warn that captures contain tokens and personal data.",
    input_schema: {
      type: "object",
      properties: {
        kind: { type: "string", enum: KINDS, description: "A specific evidence instruction to return" },
        idp: {
          type: "string",
          enum: ["entra", "okta", "google", "adfs", "ping", "unknown"],
          description: "The identity provider; returns its log instructions plus SAML trace and HAR",
        },
        browser: {
          type: "string",
          enum: ["chrome", "firefox", "edge", "safari", "other"],
          description: "The browser the user signed in with; selects the HAR instructions",
        },
      },
    },
  },
  handler: (input): ToolResult => {
    const kind = input["kind"] as EvidenceKind | undefined;
    const idp = input["idp"] as VendorIdp | "unknown" | undefined;
    const browser = input["browser"] as Browser | undefined;
    if (!kind && !idp && !browser) {
      return {
        success: true,
        data: { available: EVIDENCE.map((e) => ({ kind: e.kind, title: e.title, whenToUse: e.whenToUse })) },
      };
    }
    return { success: true, data: { instructions: evidenceFor({ kind, idp, browser }) } };
  },
};
