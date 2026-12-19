// Live-test configuration, from environment variables only. Secrets
// (LIVE_PASSWORD, LIVE_CLIENT_SECRET) are read here and never printed.
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const core = await import(resolve(here, "../../packages/core/dist/index.js")).catch(() => {
  throw new Error("Build the repo first: npm run build (from the repo root).");
});

export const TARGETS = ["entra-saml", "entra-oidc", "okta-saml", "okta-oidc", "google-saml"];

function need(env, name) {
  const v = env[name];
  if (!v) throw new Error(`Set ${name}. See docs/testing/live-tenants.md.`);
  return v;
}

/** Turn the environment into the test app's settings. */
export function loadConfig(env = process.env, { forPlan = false } = {}) {
  const target = need(env, "LIVE_TARGET");
  if (!TARGETS.includes(target)) throw new Error(`LIVE_TARGET must be one of ${TARGETS.join(", ")}.`);
  const [idp, protocol] = target.split("-");
  const port = Number(env.LIVE_PORT ?? 8443);
  const baseUrl = `https://localhost:${port}`;
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const outDir = resolve(env.LIVE_OUT_DIR ?? resolve(here, "out", `${target}-${stamp}`));
  const cfg = { target, idp, protocol, port, baseUrl, outDir };

  if (protocol === "saml" && forPlan) {
    return {
      ...cfg,
      idpId: idp,
      spEntityId: env.LIVE_SP_ENTITY_ID ?? "urn:sso-integration-agent:live-test",
      acsUrl: `${baseUrl}/saml/acs`,
      nameIdFormat: env.LIVE_NAME_ID_FORMAT ? core.normalizeNameIdFormat(env.LIVE_NAME_ID_FORMAT) : undefined,
    };
  }
  if (protocol === "saml") {
    const mdPath = resolve(need(env, "LIVE_IDP_METADATA"));
    const md = core.parseIdpMetadata(readFileSync(mdPath, "utf8"));
    const sso = md.ssoServices.find((s) => /HTTP-Redirect/i.test(s.binding)) ?? md.ssoServices[0];
    const certs = md.signingCertificates.length > 0 ? md.signingCertificates : md.certificates;
    if (!md.entityId || !sso || certs.length === 0) {
      throw new Error(`${mdPath} lacks an entityID, a SingleSignOnService or a certificate: ${md.parseErrors.join("; ")}`);
    }
    return {
      ...cfg,
      idpMetadataPath: mdPath,
      idp: { ...{ name: idp }, entityId: md.entityId, ssoUrl: sso.location, certs: certs.map((c) => c.replace(/\s+/g, "")) },
      idpId: idp,
      spEntityId: env.LIVE_SP_ENTITY_ID ?? "urn:sso-integration-agent:live-test",
      acsUrl: `${baseUrl}/saml/acs`,
      nameIdFormat: env.LIVE_NAME_ID_FORMAT ? core.normalizeNameIdFormat(env.LIVE_NAME_ID_FORMAT) : undefined,
      wantAssertionsSigned: env.LIVE_WANT_ASSERTIONS_SIGNED !== "false",
    };
  }
  return {
    ...cfg,
    idpId: idp,
    issuer: need(env, "LIVE_ISSUER"),
    clientId: need(env, "LIVE_CLIENT_ID"),
    clientSecret: env.LIVE_CLIENT_SECRET || undefined,
    redirectUri: `${baseUrl}/oidc/callback`,
    extraCaFile: env.LIVE_EXTRA_CA_FILE ? resolve(env.LIVE_EXTRA_CA_FILE) : undefined,
  };
}

/** The values to give `sso-auditor plan` for this target. */
export function planArgs(cfg) {
  return cfg.protocol === "saml"
    ? ["--idp", cfg.idpId, "--protocol", "saml", "--name", "SSO Integration Agent live test", "--entity-id", cfg.spEntityId, "--acs-url", cfg.acsUrl, ...(cfg.nameIdFormat ? ["--name-id-format", cfg.nameIdFormat] : [])]
    : ["--idp", cfg.idpId, "--protocol", "oidc", "--name", "SSO Integration Agent live test", "--app-type", cfg.clientSecret ? "web" : "spa", "--redirect-uri", cfg.redirectUri];
}
