import type { ParsedSpMetadata } from "../parsers/metadata.js";
import type { AppField, AppSpec, HandoffValue, SetupGuide, SetupStep } from "./types.js";
import { preflight, type PreflightFinding } from "./preflight.js";
import { normalizeNameIdFormat } from "./nameid.js";

export interface PlanStep extends Omit<SetupStep, "uses" | "onlyFor"> {
  number: number;
}

export interface PlanHandoff extends Omit<HandoffValue, "onlyFor"> {}

export interface IntegrationPlan {
  guide: Pick<SetupGuide, "id" | "idp" | "protocol" | "title" | "adminRole" | "sourceUrl" | "verification"> & {
    limits: string[];
  };
  app: AppSpec;
  /** Where each value came from: the caller, or the SP metadata. */
  valueSources: Partial<Record<AppField, "input" | "sp-metadata">>;
  /** Required values that are still missing; their placeholders read "<... not given>". */
  missing: { field: AppField; vendorName: string }[];
  preflight: PreflightFinding[];
  ready: boolean;
  steps: PlanStep[];
  handoff: PlanHandoff[];
  verify: string[];
}

const FIELD_LABELS: Record<AppField, string> = {
  appName: "app name",
  spEntityId: "SP entity ID",
  acsUrl: "ACS URL",
  signOnUrl: "sign-on URL",
  nameIdFormat: "NameID format",
  attributes: "attributes",
  redirectUris: "redirect URIs",
  appType: "app type",
};

function isGiven(v: unknown): boolean {
  if (Array.isArray(v)) return v.length > 0;
  return typeof v === "string" && v.trim() !== "";
}

function vendorName(guide: SetupGuide, field: AppField): string {
  return guide.fieldNames[field] ?? FIELD_LABELS[field];
}

const PLACEHOLDER = /\{\{(\w+)\}\}/g;

function valueOf(app: AppSpec, field: AppField): string | undefined {
  const v = app[field];
  if (Array.isArray(v)) return v.length > 0 ? v.join(", ") : undefined;
  return typeof v === "string" && v.trim() !== "" ? v : undefined;
}

/** Fill {{placeholders}}; drop [[optional]] segments whose placeholders have no value. */
function fill(text: string, guide: SetupGuide, app: AppSpec): string {
  const optional = text.replace(/\[\[(.*?)\]\]/g, (_m, inner: string) => {
    const keys = [...inner.matchAll(PLACEHOLDER)].map((m) => m[1] as AppField);
    return keys.every((k) => valueOf(app, k) !== undefined) ? inner : "";
  });
  return optional.replace(PLACEHOLDER, (_m, key: string) => {
    const field = key as AppField;
    return valueOf(app, field) ?? `<${vendorName(guide, field)}: not given>`;
  });
}

/**
 * Take the SP entity ID, ACS URL and NameID format from SP metadata where the
 * caller didn't give them. The ACS prefers the default, then HTTP-POST.
 */
export function specFromSpMetadata(md: ParsedSpMetadata): AppSpec {
  const spec: AppSpec = {};
  if (md.entityId) spec.spEntityId = md.entityId;
  const post = md.acsServices.filter((s) => /HTTP-POST/i.test(s.binding));
  const acs = md.acsServices.find((s) => s.isDefault) ?? post[0] ?? md.acsServices[0];
  if (acs) spec.acsUrl = acs.location;
  const fmt = md.nameIdFormats[0];
  if (fmt) spec.nameIdFormat = fmt;
  const attrs = md.requiredAttributes.map((a) => a.friendlyName ?? a.name).filter(Boolean);
  if (attrs.length > 0) spec.attributes = attrs;
  return spec;
}

export function buildPlan(guide: SetupGuide, input: AppSpec, spMetadata?: ParsedSpMetadata): IntegrationPlan {
  const fromMd = spMetadata ? specFromSpMetadata(spMetadata) : {};
  const app: AppSpec = {};
  const valueSources: IntegrationPlan["valueSources"] = {};
  for (const key of Object.keys(FIELD_LABELS) as AppField[]) {
    const given = input[key];
    const md = fromMd[key];
    if (isGiven(given)) {
      (app as Record<string, unknown>)[key] = given;
      valueSources[key] = "input";
    } else if (isGiven(md)) {
      (app as Record<string, unknown>)[key] = md;
      valueSources[key] = "sp-metadata";
    }
  }
  if (app.nameIdFormat) app.nameIdFormat = normalizeNameIdFormat(app.nameIdFormat);
  if (guide.protocol === "oidc" && !app.appType) app.appType = "web";

  const missing = guide.requires
    .filter((f) => !isGiven(app[f]))
    .map((field) => ({ field, vendorName: vendorName(guide, field) }));

  const findings = preflight(guide, app, input, spMetadata);

  const relevant = (s: { onlyFor?: string[] }) => !s.onlyFor || !app.appType || s.onlyFor.includes(app.appType);
  const steps = guide.steps
    .filter(relevant)
    .map((s, n): PlanStep => {
      const { uses: _uses, onlyFor: _onlyFor, ...rest } = s;
      return {
        ...rest,
        number: n + 1,
        action: fill(s.action, guide, app),
        ...(s.menuPath ? { menuPath: fill(s.menuPath, guide, app) } : {}),
        ...(s.sourceUrl ? {} : { sourceUrl: guide.sourceUrl }),
      };
    });

  const handoff = guide.handoff.filter(relevant).map(({ onlyFor: _o, ...h }) => ({
    ...h,
    where: fill(h.where, guide, app),
  }));

  return {
    guide: {
      id: guide.id,
      idp: guide.idp,
      protocol: guide.protocol,
      title: guide.title,
      ...(guide.adminRole ? { adminRole: guide.adminRole } : {}),
      sourceUrl: guide.sourceUrl,
      verification: guide.verification,
      limits: guide.limits ?? [],
    },
    app,
    valueSources,
    missing,
    preflight: findings,
    ready: missing.length === 0 && !findings.some((f) => f.severity === "error"),
    steps,
    handoff,
    verify: verifySteps(guide),
  };
}

function verifySteps(guide: SetupGuide): string[] {
  if (guide.protocol === "saml") {
    return [
      "Before the first sign-in: export the IdP metadata (and the SP metadata, if the app publishes it) and run verify_integration with them and the values in this plan. It checks the signing certificate's dates, the SSO endpoint and that both sides agree on entity IDs and the ACS URL.",
      "After the test sign-in: capture the SAML response (SAML-tracer or a HAR file; extract_from_har pulls it out of a HAR) and run verify_integration again with it. It checks status, issuer, audience, destination, signature and validity window.",
      "If the test sign-in shows an error page, run triage_error with the error code or message.",
    ];
  }
  return [
    "Before the first sign-in: save the IdP's discovery document (the /.well-known/openid-configuration URL from the handoff values) to a file and run verify_integration with it, the expected issuer and the client ID.",
    "After the test sign-in: save the ID token the app received to a file and run verify_integration again with it. It checks issuer, audience (client ID), expiry, algorithm and key ID against the discovery document.",
    "If the test sign-in shows an error page or an OAuth error (error=... in the redirect), run triage_error with the code.",
  ];
}
