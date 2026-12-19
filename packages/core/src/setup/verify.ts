import { X509Certificate } from "node:crypto";
import type { ParsedIdpMetadata, ParsedSpMetadata } from "../parsers/metadata.js";
import type { ParsedSamlResponse } from "../parsers/saml.js";
import type { DecodedJwt } from "../parsers/jwt.js";
import type { VendorIdp } from "../catalog/types.js";
import { normalizeNameIdFormat } from "./nameid.js";

export type CheckStatus = "pass" | "fail" | "warn" | "skip";

export interface IntegrationCheck {
  id: string;
  status: CheckStatus;
  title: string;
  detail: string;
  /** Who fixes a failure: the IdP admin, the app (SP) side, or either. */
  fixSide?: "idp" | "sp" | "idp-or-sp";
  fix?: string;
}

export interface VerificationResult {
  protocol: "saml" | "oidc";
  /** pre-login: only metadata/discovery checked. post-login: a real sign-in's response or token checked. */
  stage: "pre-login" | "post-login";
  verdict: "working" | "ready-to-test" | "broken" | "incomplete";
  counts: Record<CheckStatus, number>;
  checks: IntegrationCheck[];
  next: string[];
}

/** Certificates expiring within this many days get a warning. */
export const CERT_WARN_DAYS = 30;
const DAY_MS = 24 * 60 * 60 * 1000;
/** Assertion validity windows longer than this get a warning. */
export const MAX_WINDOW_MINUTES = 24 * 60;

function sameExceptSlashOrCase(a: string, b: string): boolean {
  const n = (s: string) => s.trim().replace(/\/+$/, "").toLowerCase();
  return a !== b && n(a) === n(b);
}

function mismatch(what: string, got: string, want: string): string {
  return sameExceptSlashOrCase(got, want)
    ? `${what} is "${got}" but should be "${want}": they differ only by a trailing slash or letter case, and the comparison is exact.`
    : `${what} is "${got}" but should be "${want}".`;
}

function pemBody(b64: string): string {
  const body = b64.replace(/\s+/g, "");
  return `-----BEGIN CERTIFICATE-----\n${body.match(/.{1,64}/g)?.join("\n") ?? body}\n-----END CERTIFICATE-----\n`;
}

/** Validity of an X509Certificate string from metadata (base64 DER, no PEM armour). */
export function certificateDates(b64: string): { validFrom: Date; validTo: Date; subject: string } | null {
  try {
    const cert = new X509Certificate(pemBody(b64));
    return { validFrom: new Date(cert.validFrom), validTo: new Date(cert.validTo), subject: cert.subject };
  } catch {
    return null;
  }
}

function summarize(
  protocol: "saml" | "oidc",
  checks: IntegrationCheck[],
  postLogin: boolean,
  next: string[],
): VerificationResult {
  const counts: Record<CheckStatus, number> = { pass: 0, fail: 0, warn: 0, skip: 0 };
  for (const c of checks) counts[c.status]++;
  const verdict: VerificationResult["verdict"] =
    counts.fail > 0 ? "broken" : counts.pass === 0 ? "incomplete" : postLogin ? "working" : "ready-to-test";
  return { protocol, stage: postLogin ? "post-login" : "pre-login", verdict, counts, checks, next };
}

// ── SAML ──────────────────────────────────────────────────────────────────────

export interface SamlVerifyInput {
  idp?: VendorIdp;
  expectedSpEntityId?: string;
  expectedAcsUrl?: string;
  expectedNameIdFormat?: string;
  idpMetadata?: ParsedIdpMetadata;
  spMetadata?: ParsedSpMetadata;
  response?: ParsedSamlResponse;
  now?: Date;
}

export function verifySaml(input: SamlVerifyInput): VerificationResult {
  const now = input.now ?? new Date();
  const checks: IntegrationCheck[] = [];
  const add = (c: IntegrationCheck) => checks.push(c);
  const { idpMetadata: idp, spMetadata: sp, response } = input;
  const entityId = input.expectedSpEntityId ?? sp?.entityId ?? undefined;
  const acsUrl = input.expectedAcsUrl ?? undefined;

  // IdP metadata
  if (!idp) {
    add({ id: "idp-metadata", status: "skip", title: "IdP metadata", detail: "No IdP metadata given. Export it from the IdP console (see the plan's handoff values) to check endpoints and the signing certificate." });
  } else {
    if (idp.parseErrors.length > 0)
      add({ id: "idp-metadata-parse", status: "fail", title: "IdP metadata parses", detail: idp.parseErrors.join("; "), fixSide: "idp", fix: "Download the metadata again from the IdP console; the file may be truncated or not metadata." });
    add(idp.entityId
      ? { id: "idp-entity-id", status: "pass", title: "IdP entity ID present", detail: `IdP entity ID: ${idp.entityId}` }
      : { id: "idp-entity-id", status: "fail", title: "IdP entity ID present", detail: "The IdP metadata has no entityID.", fixSide: "idp" });
    const sso = idp.ssoServices.filter((s) => /HTTP-(Redirect|POST)/i.test(s.binding));
    add(sso.length > 0
      ? { id: "idp-sso-endpoint", status: "pass", title: "IdP sign-in endpoint", detail: `SingleSignOnService: ${sso.map((s) => `${s.location} (${s.binding.split(":").pop()})`).join(", ")}` }
      : { id: "idp-sso-endpoint", status: "fail", title: "IdP sign-in endpoint", detail: "The IdP metadata lists no HTTP-Redirect or HTTP-POST SingleSignOnService.", fixSide: "idp" });
    for (const s of sso) {
      if (!s.location.startsWith("https://"))
        add({ id: "idp-sso-https", status: "warn", title: "IdP sign-in endpoint uses HTTPS", detail: `${s.location} is not HTTPS.`, fixSide: "idp" });
    }
    const certs = idp.signingCertificates.length > 0 ? idp.signingCertificates : idp.certificates;
    if (certs.length === 0) {
      add({ id: "idp-signing-cert", status: "fail", title: "IdP signing certificate", detail: "The IdP metadata has no X509 certificate, so the app cannot check signatures.", fixSide: "idp" });
    }
    certs.forEach((c, i) => {
      const id = `idp-signing-cert${certs.length > 1 ? `-${i + 1}` : ""}`;
      const d = certificateDates(c);
      if (!d) {
        add({ id, status: "warn", title: "IdP signing certificate dates", detail: "The certificate could not be read; its dates are unknown." });
        return;
      }
      const days = Math.floor((d.validTo.getTime() - now.getTime()) / DAY_MS);
      const range = `valid ${d.validFrom.toISOString().slice(0, 10)} to ${d.validTo.toISOString().slice(0, 10)}`;
      if (d.validFrom > now)
        add({ id, status: "fail", title: "IdP signing certificate dates", detail: `Not valid yet (${range}).`, fixSide: "idp", fix: "Make the currently valid certificate the active one in the IdP console, and give the app that certificate." });
      else if (days < 0)
        add({ id, status: "fail", title: "IdP signing certificate dates", detail: `Expired ${-days} day(s) ago (${range}).`, fixSide: "idp", fix: "Create a new signing certificate in the IdP console, activate it, and give the new certificate (or metadata) to the app." });
      else if (days <= CERT_WARN_DAYS)
        add({ id, status: "warn", title: "IdP signing certificate dates", detail: `Expires in ${days} day(s) (${range}). Plan the rollover now: the app needs the new certificate before the old one expires.`, fixSide: "idp" });
      else add({ id, status: "pass", title: "IdP signing certificate dates", detail: `${range} (${days} days left).` });
    });
  }

  // SP metadata
  if (sp) {
    if (input.expectedSpEntityId && sp.entityId)
      add(sp.entityId === input.expectedSpEntityId
        ? { id: "sp-entity-id", status: "pass", title: "SP entity ID agrees", detail: `SP metadata entityID matches: ${sp.entityId}` }
        : { id: "sp-entity-id", status: "fail", title: "SP entity ID agrees", detail: mismatch("The SP metadata's entityID", sp.entityId, input.expectedSpEntityId), fixSide: "idp-or-sp", fix: "Use the SP metadata's entityID, exactly, as the IdP's audience / Identifier." });
    if (acsUrl && sp.acsServices.length > 0)
      add(sp.acsServices.some((s) => s.location === acsUrl)
        ? { id: "sp-acs", status: "pass", title: "ACS URL agrees", detail: `The SP metadata lists ${acsUrl}.` }
        : { id: "sp-acs", status: "fail", title: "ACS URL agrees", detail: `${acsUrl} is not among the SP metadata's ACS URLs (${sp.acsServices.map((s) => s.location).join(", ")}).`, fixSide: "idp-or-sp" });
  }

  // SAML response from a real sign-in
  if (response) {
    if (response.parseErrors.length > 0)
      add({ id: "response-parse", status: "fail", title: "SAML response parses", detail: response.parseErrors.join("; ") });
    const status = response.statusCode;
    if (status)
      add(/:Success$/.test(status)
        ? { id: "response-status", status: "pass", title: "IdP answered Success", detail: status }
        : { id: "response-status", status: "fail", title: "IdP answered Success", detail: `Status ${status}${response.statusMessage ? `: ${response.statusMessage}` : ""}. Run triage_error with this status and message.`, fixSide: "idp" });
    const a = response.assertions[0];
    if (!a) {
      add({ id: "response-assertion", status: response.type === "response" && /:Success$/.test(status ?? "") ? "warn" : "fail", title: "Assertion present", detail: "No readable assertion. It may be encrypted (EncryptedAssertion); then only the app can read it. Check the app's log for the decrypted result." });
    } else {
      const issuer = a.issuer ?? response.issuer;
      if (idp?.entityId && issuer)
        add(issuer === idp.entityId
          ? { id: "response-issuer", status: "pass", title: "Issuer is the IdP", detail: `Issuer: ${issuer}` }
          : { id: "response-issuer", status: "fail", title: "Issuer is the IdP", detail: mismatch("The assertion's Issuer", issuer, idp.entityId), fixSide: "idp-or-sp", fix: "Give the app the IdP entity ID / issuer from the current IdP metadata." });
      if (entityId)
        add(a.conditions.audiences.includes(entityId)
          ? { id: "response-audience", status: "pass", title: "Audience is the app", detail: `Audience includes ${entityId}.` }
          : { id: "response-audience", status: "fail", title: "Audience is the app", detail: a.conditions.audiences.length === 0 ? "The assertion has no Audience." : a.conditions.audiences.map((x) => mismatch("Audience", x, entityId)).join(" "), fixSide: "idp", fix: "Set the IdP's audience / Identifier (Entity ID) field to the SP entity ID, character for character." });
      const recipient = a.subject.confirmationRecipient;
      const dest = response.destination;
      if (acsUrl) {
        for (const [label, v] of [["Destination", dest], ["SubjectConfirmationData Recipient", recipient]] as const) {
          if (!v) continue;
          add(v === acsUrl
            ? { id: `response-${label === "Destination" ? "destination" : "recipient"}`, status: "pass", title: `${label} is the ACS URL`, detail: v }
            : { id: `response-${label === "Destination" ? "destination" : "recipient"}`, status: "fail", title: `${label} is the ACS URL`, detail: mismatch(label, v, acsUrl), fixSide: "idp", fix: "Set the IdP's ACS / Reply URL / Single sign-on URL field to the app's ACS URL exactly." });
        }
      }
      const signed = response.isSigned || a.isSigned;
      const wantAssertion = sp?.wantAssertionsSigned === true;
      add(!signed
        ? { id: "response-signed", status: "fail", title: "Signed by the IdP", detail: "Neither the response nor the assertion has a Signature.", fixSide: "idp" }
        : wantAssertion && !a.isSigned
          ? { id: "response-signed", status: "fail", title: "Signed by the IdP", detail: "The SP metadata sets WantAssertionsSigned, but only the response is signed.", fixSide: "idp", fix: "In the IdP, sign the assertion (or both response and assertion)." }
          : { id: "response-signed", status: "pass", title: "Signed by the IdP", detail: `Signature present on the ${[response.isSigned && "response", a.isSigned && "assertion"].filter(Boolean).join(" and ")}. The signature value itself is checked by the app, not here.` });
      if (!a.subject.nameId)
        add({ id: "response-nameid", status: "fail", title: "NameID present", detail: "The assertion has no NameID: the app cannot tell who signed in.", fixSide: "idp" });
      else if (input.expectedNameIdFormat) {
        const want = normalizeNameIdFormat(input.expectedNameIdFormat);
        const got = a.subject.nameIdFormat ?? "(none)";
        add(got === want
          ? { id: "response-nameid", status: "pass", title: "NameID format", detail: got }
          : { id: "response-nameid", status: "fail", title: "NameID format", detail: `NameID format is ${got}, the app expects ${want}.`, fixSide: "idp", fix: "Change the NameID / Name ID format in the IdP to the app's expected format." });
      } else add({ id: "response-nameid", status: "pass", title: "NameID present", detail: `Format: ${a.subject.nameIdFormat ?? "(none)"}` });
      const nb = a.conditions.notBefore ? new Date(a.conditions.notBefore) : null;
      const noa = a.conditions.notOnOrAfter ? new Date(a.conditions.notOnOrAfter) : null;
      if (nb && noa) {
        const mins = Math.round((noa.getTime() - nb.getTime()) / 60000);
        add(noa <= nb
          ? { id: "response-validity", status: "fail", title: "Validity window", detail: `NotOnOrAfter (${a.conditions.notOnOrAfter}) is not after NotBefore (${a.conditions.notBefore}).`, fixSide: "idp" }
          : mins > MAX_WINDOW_MINUTES
            ? { id: "response-validity", status: "warn", title: "Validity window", detail: `${mins} minute(s), ${a.conditions.notBefore} to ${a.conditions.notOnOrAfter}. IdPs normally issue assertions valid for minutes; a window this long makes a stolen assertion reusable for longer.`, fixSide: "idp" }
            : { id: "response-validity", status: "pass", title: "Validity window", detail: `${mins} minute(s), ${a.conditions.notBefore} to ${a.conditions.notOnOrAfter}${noa < now ? " (expired now, as expected for a captured response)" : ""}.` });
      }
    }
  }

  const postLogin = Boolean(response);
  const next = postLogin
    ? ["If a check failed, fix the side it names and sign in again; then run verify_integration on the new response.", "If the IdP showed an error page instead of returning to the app, run triage_error with its code."]
    : ["Sign in to the app as an assigned test user, capture the SAML response (SAML-tracer, or a HAR passed to extract_from_har), and run verify_integration again with it."];
  return summarize("saml", checks, postLogin, next);
}

// ── OIDC ──────────────────────────────────────────────────────────────────────

export interface OidcDiscovery {
  issuer?: string;
  authorization_endpoint?: string;
  token_endpoint?: string;
  jwks_uri?: string;
  response_types_supported?: string[];
  id_token_signing_alg_values_supported?: string[];
  [k: string]: unknown;
}

export interface OidcVerifyInput {
  idp?: VendorIdp;
  clientId?: string;
  expectedIssuer?: string;
  discovery?: OidcDiscovery;
  idToken?: DecodedJwt;
  now?: Date;
}

const ISSUER_SHAPES: Partial<Record<VendorIdp, { re: RegExp; hint: string }>> = {
  entra: { re: /^https:\/\/login\.microsoftonline\.com\/[^/]+\/v2\.0$/, hint: "https://login.microsoftonline.com/{tenant-id}/v2.0" },
  okta: { re: /^https:\/\/[^/]+(\/oauth2\/[^/]+)?$/, hint: "https://{yourOktaDomain} or https://{yourOktaDomain}/oauth2/{authorizationServerId}" },
};

export function verifyOidc(input: OidcVerifyInput): VerificationResult {
  const now = input.now ?? new Date();
  const checks: IntegrationCheck[] = [];
  const add = (c: IntegrationCheck) => checks.push(c);
  const d = input.discovery;
  const issuer = input.expectedIssuer ?? d?.issuer;

  if (!d) {
    add({ id: "discovery", status: "skip", title: "Discovery document", detail: "No discovery document given. Save {issuer}/.well-known/openid-configuration to a file to check it." });
  } else {
    if (!d.issuer) add({ id: "discovery-issuer", status: "fail", title: "Issuer in discovery", detail: "The discovery document has no issuer." });
    else if (input.expectedIssuer)
      add(d.issuer === input.expectedIssuer
        ? { id: "discovery-issuer", status: "pass", title: "Issuer in discovery", detail: d.issuer }
        : { id: "discovery-issuer", status: "fail", title: "Issuer in discovery", detail: mismatch("The discovery issuer", d.issuer, input.expectedIssuer), fixSide: "sp", fix: "Configure the app with the issuer exactly as the discovery document states it (or load the right discovery URL)." });
    else add({ id: "discovery-issuer", status: "pass", title: "Issuer in discovery", detail: d.issuer });
    const shape = input.idp ? ISSUER_SHAPES[input.idp] : undefined;
    if (shape && d.issuer && !shape.re.test(d.issuer))
      add({ id: "discovery-issuer-shape", status: "warn", title: "Issuer shape", detail: `${d.issuer} doesn't look like ${shape.hint}. Check the app points at the intended tenant or authorization server.` });
    for (const k of ["authorization_endpoint", "token_endpoint", "jwks_uri"] as const) {
      const v = d[k];
      add(typeof v === "string" && v.startsWith("https://")
        ? { id: `discovery-${k}`, status: "pass", title: `${k} (HTTPS)`, detail: v }
        : { id: `discovery-${k}`, status: "fail", title: `${k} (HTTPS)`, detail: v ? `${v} is not HTTPS.` : `The discovery document has no ${k}.` });
    }
    const rts = d.response_types_supported ?? [];
    if (rts.length > 0)
      add(rts.includes("code")
        ? { id: "discovery-code-flow", status: "pass", title: "Authorization code flow offered", detail: "response_types_supported includes code." }
        : { id: "discovery-code-flow", status: "fail", title: "Authorization code flow offered", detail: `response_types_supported is ${rts.join(", ")}; it has no code.` });
  }

  const t = input.idToken;
  if (t) {
    if (t.decodeError) add({ id: "token-decode", status: "fail", title: "ID token decodes", detail: t.decodeError });
    else {
      const p = t.payload;
      if (issuer)
        add(p.iss === issuer
          ? { id: "token-issuer", status: "pass", title: "Token issuer", detail: `iss: ${p.iss}` }
          : { id: "token-issuer", status: "fail", title: "Token issuer", detail: mismatch("iss", String(p.iss), issuer), fixSide: "idp-or-sp", fix: "Point the app at the authorization server that issued this token, or change which one the app requests tokens from." });
      if (input.clientId) {
        const aud = Array.isArray(p.aud) ? p.aud : p.aud ? [p.aud] : [];
        add(aud.includes(input.clientId)
          ? { id: "token-audience", status: "pass", title: "Audience is the client ID", detail: `aud includes ${input.clientId}.` }
          : { id: "token-audience", status: "fail", title: "Audience is the client ID", detail: `aud is ${aud.join(", ") || "(none)"}, not the client ID ${input.clientId}.`, fixSide: "sp", fix: "Configure the app with the client ID of the app registration / integration that issued this token." });
        if (aud.length > 1 && p["azp"] !== input.clientId)
          add({ id: "token-azp", status: "fail", title: "azp is the client ID", detail: `The token has several audiences and azp is ${String(p["azp"] ?? "(none)")}, not ${input.clientId}.` });
      }
      const alg = t.header.alg ?? "";
      const algs = d?.id_token_signing_alg_values_supported;
      add(!alg || alg.toLowerCase() === "none"
        ? { id: "token-alg", status: "fail", title: "Signed token", detail: "alg is none or missing: the token is unsigned.", fixSide: "idp" }
        : algs && !algs.includes(alg)
          ? { id: "token-alg", status: "warn", title: "Signed token", detail: `alg ${alg} is not in the discovery document's id_token_signing_alg_values_supported (${algs.join(", ")}).` }
          : { id: "token-alg", status: "pass", title: "Signed token", detail: `alg ${alg}. The signature itself is checked by the app against jwks_uri, not here.` });
      if (!t.header.kid) add({ id: "token-kid", status: "warn", title: "Key ID", detail: "The token header has no kid; the app has to try every key in the JWKS." });
      if (!p.sub) add({ id: "token-sub", status: "fail", title: "Subject", detail: "The token has no sub claim.", fixSide: "idp" });
      if (p.exp && p.iat) {
        const mins = Math.round((p.exp - p.iat) / 60);
        add(p.exp <= p.iat
          ? { id: "token-lifetime", status: "fail", title: "Token lifetime", detail: "exp is not after iat.", fixSide: "idp" }
          : { id: "token-lifetime", status: "pass", title: "Token lifetime", detail: `${mins} minute(s)${p.exp * 1000 < now.getTime() ? " (expired now, as expected for a captured token)" : ""}.` });
      } else add({ id: "token-lifetime", status: "fail", title: "Token lifetime", detail: "The token lacks exp or iat." });
    }
  }

  const postLogin = Boolean(t);
  const next = postLogin
    ? ["If a check failed, fix the side it names and sign in again; then run verify_integration on the new token.", "If the redirect back to the app carried error=..., run triage_error with that code."]
    : ["Sign in to the app as an assigned test user, save the ID token it received to a file, and run verify_integration again with it."];
  return summarize("oidc", checks, postLogin, next);
}
