import type { VendorIdp } from "../catalog/types.js";
import type { SetupGuide, SetupProtocol } from "./types.js";
import { ENTRA_OIDC, ENTRA_SAML } from "./guides/entra.js";
import { OKTA_OIDC, OKTA_SAML } from "./guides/okta.js";
import { GOOGLE_SAML } from "./guides/google.js";

/** Every setup guide, one per IdP and protocol. */
export const SETUP_GUIDES: readonly SetupGuide[] = [ENTRA_SAML, ENTRA_OIDC, OKTA_SAML, OKTA_OIDC, GOOGLE_SAML];

export function findGuide(idp: VendorIdp, protocol: SetupProtocol): SetupGuide | undefined {
  return SETUP_GUIDES.find((g) => g.idp === idp && g.protocol === protocol);
}

export { buildPlan, specFromSpMetadata } from "./plan.js";
export type { IntegrationPlan, PlanStep, PlanHandoff } from "./plan.js";
export { preflight } from "./preflight.js";
export type { PreflightFinding } from "./preflight.js";
export { NAME_ID_FORMATS, normalizeNameIdFormat } from "./nameid.js";
export type * from "./types.js";
export { verifySaml, verifyOidc, certificateDates, CERT_WARN_DAYS } from "./verify.js";
export type { CheckStatus, IntegrationCheck, VerificationResult, SamlVerifyInput, OidcVerifyInput, OidcDiscovery } from "./verify.js";
