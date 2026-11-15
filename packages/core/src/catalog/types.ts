import type { Severity } from "../types.js";

export type IdpId = "entra" | "okta" | "google" | "adfs" | "ping" | "saml"; // "saml" = SAML 2.0 standard, IdP-neutral
export type VendorIdp = Exclude<IdpId, "saml">;
export type Protocol = "saml" | "oidc" | "both";
export type FixSide = "idp" | "sp" | "user" | "idp-or-sp" | "network";
export type Verification = "live-tenant" | "vendor-docs";
export type CodeKind = "vendor-code" | "status-urn" | "oauth-error" | "event-id" | "message-only";
export type EvidenceKind =
  | "saml-tracer" | "har-chrome" | "har-firefox" | "har-edge" | "har-safari"
  | "entra-sign-in-logs" | "okta-system-log" | "adfs-event-log" | "google-audit-log" | "ping-logs";

/** Hosts a catalog/evidence sourceUrl may point at (official vendor and standards pages only). */
export const OFFICIAL_SOURCE_HOSTS: readonly string[] = [
  "learn.microsoft.com",
  "help.okta.com",
  "developer.okta.com",
  "support.google.com",
  "developers.google.com",
  "docs.pingidentity.com",
  "apidocs.pingidentity.com",
  "docs.oasis-open.org",
  "developer.chrome.com",
  "firefox-source-docs.mozilla.org",
  "developer.mozilla.org",
  "addons.mozilla.org",
  "chromewebstore.google.com",
  "support.apple.com",
  "developer.apple.com",
  "support.okta.com",
  "support.pingidentity.com",
];

export interface FixStep {
  side: Exclude<FixSide, "idp-or-sp">; // who performs this step
  action: string;                       // imperative, specific
  menuPath?: string;                    // console path, segments joined by " > "
  pathConfirmed: boolean;               // true only if the path is stated in sourceUrl (or step sourceUrl); true when no menuPath
  note?: string;                        // required when pathConfirmed is false
  sourceUrl?: string;                   // only when the step comes from a different page than the entry
}

export interface CatalogEntry {
  code: string;
  aliases?: string[];
  codeKind: CodeKind;
  idp: IdpId;
  protocol: Protocol;
  title: string;
  description: string;
  messagePatterns: string[];
  causes: string[];
  fixSide: FixSide;
  severity: Severity;
  fixSteps: FixStep[];
  solvableFromScreenshot: boolean;
  evidenceIfUnsolved: EvidenceKind[];
  sourceUrl: string;
  verification: Verification;
  unconfirmed?: string;
}

export interface IdpInfo {
  idp: IdpId;
  name: string;
  protocols: Protocol[];
  hostSuffixes: string[];
  pathHints: string[];
  codePattern?: RegExp;
  errorReferenceUrl: string;
  logEvidence?: EvidenceKind;
  fixtures: string[];
}

export interface EvidenceInstructions {
  kind: EvidenceKind;
  title: string;
  appliesTo: string;
  whenToUse: string;
  steps: string[];
  whatToSend: string;
  privacyWarning: string;
  sourceUrl: string;
  extraSourceUrls?: string[];
  verification: Verification;
  unconfirmed?: string;
}
