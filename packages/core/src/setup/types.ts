import type { VendorIdp, Verification } from "../catalog/types.js";

/** Protocols a setup guide covers. */
export type SetupProtocol = "saml" | "oidc";

/** OIDC client types; they decide whether the app gets a client secret. */
export type OidcAppType = "web" | "spa" | "native";

/** What a step is for. Steps run in the order the guide lists them (the console's own order). */
export type SetupPhase = "create" | "configure" | "assign" | "handoff" | "test";

/**
 * Values that describe the app being connected. Placeholders in a guide's
 * steps ({{acsUrl}}, {{spEntityId}} ...) are filled from these.
 */
export interface AppSpec {
  appName?: string;
  /** SAML: the SP entity ID (the IdP sends it as the assertion's Audience). */
  spEntityId?: string;
  /** SAML: the SP's Assertion Consumer Service URL. */
  acsUrl?: string;
  /** SAML: optional SP sign-on URL (starts SP-initiated sign-in). */
  signOnUrl?: string;
  /** SAML: the NameID format the SP expects, as a URN. */
  nameIdFormat?: string;
  /** SAML attribute names or OIDC claims the app needs. */
  attributes?: string[];
  /** OIDC: redirect (callback) URIs. */
  redirectUris?: string[];
  /** OIDC: kind of client. */
  appType?: OidcAppType;
}

export type AppField = keyof AppSpec;

export interface SetupStep {
  phase: SetupPhase;
  /** Who does the step: the IdP admin, or whoever configures the app (SP). */
  side: "idp" | "sp";
  /**
   * Imperative and specific. May hold {{placeholders}} for AppSpec fields.
   * Text inside [[...]] is dropped when a placeholder in it has no value.
   */
  action: string;
  /** Console path, segments joined by " > ". May hold {{appName}}. */
  menuPath?: string;
  /** true only if the path is stated in the guide's (or step's) source page; true when no menuPath. */
  pathConfirmed: boolean;
  /** Required when pathConfirmed is false; otherwise an optional caveat. */
  note?: string;
  /** Only when the step comes from a different page than the guide. */
  sourceUrl?: string;
  /** AppSpec fields this step needs (used to list missing inputs). */
  uses?: AppField[];
  /** Only for this OIDC app type (for example, client secrets are for web apps). */
  onlyFor?: OidcAppType[];
}

/** A value the IdP produces that the app (SP) must be given. */
export interface HandoffValue {
  /** What the vendor calls it, word for word. */
  idpLabel: string;
  /** What it usually is on the app's side. */
  spMeaning: string;
  /** Where to find it in the IdP console. */
  where: string;
  /** Treat as a secret: never paste it into chat or tickets. */
  secret?: boolean;
  onlyFor?: OidcAppType[];
}

/** A rule a vendor page states about an input value; preflight enforces it. */
export interface VendorRule {
  field: AppField;
  /** Machine check id, see preflight.ts. */
  check: "https" | "no-underscore" | "absolute-uri" | "no-wildcard";
  message: string;
  sourceUrl?: string;
}

export interface SetupGuide {
  /** For example "entra-saml". */
  id: `${VendorIdp}-${SetupProtocol}`;
  idp: VendorIdp;
  protocol: SetupProtocol;
  title: string;
  /** Least-privileged admin role the source names, if it names one. */
  adminRole?: string;
  /** The vendor page the steps are written from. */
  sourceUrl: string;
  /** Other vendor pages steps cite. */
  extraSourceUrls?: string[];
  verification: Verification;
  /** The vendor's own field names for the AppSpec values. */
  fieldNames: Partial<Record<AppField, string>>;
  /** AppSpec fields the guide cannot do without. */
  requires: AppField[];
  steps: SetupStep[];
  handoff: HandoffValue[];
  rules: VendorRule[];
  /** What the guide does not cover yet. */
  limits?: string[];
}
