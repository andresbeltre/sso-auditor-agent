// A minimal relying party for live-tenant tests: a SAML service provider and
// an OIDC client in one HTTPS server on localhost. It does what a real app
// does with a sign-in (signature, audience, issuer, nonce and expiry checks
// by @node-saml/node-saml and openid-client) and keeps what it received so
// `sso-auditor verify` can check it too.
//
// Configuration is read from the environment; see config.mjs.
import { createServer } from "node:https";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { SAML } from "@node-saml/node-saml";
import * as oidc from "openid-client";
import selfsigned from "selfsigned";
import { loadConfig } from "./config.mjs";

const html = (title, body) =>
  `<!doctype html><meta charset="utf-8"><title>${title}</title><h1 id="status">${title}</h1><pre id="detail">${body
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")}</pre>`;

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    req.on("data", (c) => (data += c));
    req.on("end", () => resolve(data));
    req.on("error", reject);
  });
}

/**
 * Start the test app. Returns { url, close, result() } where result() is the
 * outcome of the last sign-in: { ok, protocol, error?, files }.
 */
export async function startServer(overrides = {}, env = process.env) {
  const cfg = { ...loadConfig(env), ...overrides };
  mkdirSync(cfg.outDir, { recursive: true });
  const save = (name, content) => {
    const file = join(cfg.outDir, name);
    writeFileSync(file, content);
    return file;
  };

  let last = null;
  const pending = new Map(); // OIDC state -> { verifier, nonce }

  let saml;
  if (cfg.protocol === "saml") {
    saml = new SAML({
      callbackUrl: cfg.acsUrl,
      entryPoint: cfg.idp.ssoUrl,
      issuer: cfg.spEntityId,
      audience: cfg.spEntityId,
      idpCert: cfg.idp.certs,
      idpIssuer: cfg.idp.entityId,
      identifierFormat: cfg.nameIdFormat ?? null,
      wantAssertionsSigned: cfg.wantAssertionsSigned,
      wantAuthnResponseSigned: false,
      acceptedClockSkewMs: 60_000,
      disableRequestedAuthnContext: true,
      validateInResponseTo: "never",
    });
  }

  let oidcConfig;
  if (cfg.protocol === "oidc") {
    // LIVE_EXTRA_CA_FILE: trust one more CA for the issuer (the self-test's
    // local OpenID Provider). Real tenants never need it.
    let customFetch;
    if (cfg.extraCaFile) {
      const { fetch, Agent } = await import("undici");
      const dispatcher = new Agent({ connect: { ca: readFileSync(cfg.extraCaFile) } });
      customFetch = (url, options) => fetch(url, { ...options, dispatcher });
    }
    oidcConfig = await oidc.discovery(new URL(cfg.issuer), cfg.clientId, cfg.clientSecret, undefined, customFetch ? { [oidc.customFetch]: customFetch } : undefined);
    if (customFetch) oidcConfig[oidc.customFetch] = customFetch;
    save("openid-configuration.json", JSON.stringify(oidcConfig.serverMetadata(), null, 2));
  }

  const routes = {
    "GET /": async (_req, res) => {
      res.writeHead(302, { location: cfg.protocol === "saml" ? "/saml/login" : "/oidc/login" }).end();
    },
    "GET /saml/metadata": async (_req, res) => {
      res.writeHead(200, { "content-type": "application/xml" }).end(saml.generateServiceProviderMetadata(null, null));
    },
    "GET /saml/login": async (_req, res) => {
      const url = await saml.getAuthorizeUrlAsync("", undefined, {});
      res.writeHead(302, { location: url }).end();
    },
    "POST /saml/acs": async (req, res) => {
      const form = new URLSearchParams(await readBody(req));
      const b64 = form.get("SAMLResponse") ?? "";
      const files = { samlResponse: save("saml-response.xml", Buffer.from(b64, "base64").toString("utf8")) };
      try {
        const { profile } = await saml.validatePostResponseAsync({ SAMLResponse: b64 });
        last = { ok: true, protocol: "saml", nameIdFormat: profile?.nameIDFormat ?? null, attributes: Object.keys(profile?.attributes ?? {}), files };
        res.writeHead(200, { "content-type": "text/html" }).end(html("Signed in", "The app accepted the SAML response (signature, audience, issuer and time checks passed)."));
      } catch (err) {
        last = { ok: false, protocol: "saml", error: String(err?.message ?? err), files };
        res.writeHead(401, { "content-type": "text/html" }).end(html("Sign-in rejected", last.error));
      }
    },
    "GET /oidc/login": async (_req, res) => {
      const verifier = oidc.randomPKCECodeVerifier();
      const state = oidc.randomState();
      const nonce = oidc.randomNonce();
      pending.set(state, { verifier, nonce });
      const url = oidc.buildAuthorizationUrl(oidcConfig, {
        redirect_uri: cfg.redirectUri,
        scope: "openid profile email",
        code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
        code_challenge_method: "S256",
        state,
        nonce,
      });
      res.writeHead(302, { location: url.href }).end();
    },
    "GET /oidc/callback": async (req, res) => {
      const current = new URL(req.url, cfg.baseUrl);
      const state = current.searchParams.get("state") ?? "";
      const p = pending.get(state);
      const files = { discovery: join(cfg.outDir, "openid-configuration.json") };
      try {
        if (current.searchParams.get("error")) {
          throw new Error(`${current.searchParams.get("error")}: ${current.searchParams.get("error_description") ?? ""}`);
        }
        if (!p) throw new Error("Unknown state: the sign-in did not start here, or the server restarted.");
        const tokens = await oidc.authorizationCodeGrant(oidcConfig, current, {
          pkceCodeVerifier: p.verifier,
          expectedState: state,
          expectedNonce: p.nonce,
          idTokenExpected: true,
        });
        files.idToken = save("id-token.jwt", tokens.id_token);
        last = { ok: true, protocol: "oidc", claims: Object.keys(tokens.claims() ?? {}), files };
        res.writeHead(200, { "content-type": "text/html" }).end(html("Signed in", "The app accepted the ID token (signature, issuer, audience, nonce and expiry checks passed)."));
      } catch (err) {
        last = { ok: false, protocol: "oidc", error: String(err?.message ?? err), files };
        res.writeHead(401, { "content-type": "text/html" }).end(html("Sign-in rejected", last.error));
      } finally {
        pending.delete(state);
      }
    },
    "GET /result": async (_req, res) => {
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(last));
    },
  };

  const pems = await selfsigned.generate([{ name: "commonName", value: "localhost" }], {
    days: 2,
    keySize: 2048,
    extensions: [{ name: "subjectAltName", altNames: [{ type: 2, value: "localhost" }] }],
  });
  const server = createServer({ key: pems.private, cert: pems.cert }, async (req, res) => {
    const path = new URL(req.url, cfg.baseUrl).pathname;
    const handler = routes[`${req.method} ${path}`];
    if (!handler) return res.writeHead(404).end("not found");
    try {
      await handler(req, res);
    } catch (err) {
      res.writeHead(500, { "content-type": "text/html" }).end(html("Test app error", String(err?.stack ?? err)));
    }
  });
  await new Promise((r) => server.listen(cfg.port, "127.0.0.1", r));
  return {
    url: cfg.baseUrl,
    config: cfg,
    result: () => last,
    close: () => new Promise((r) => server.close(r)),
  };
}

// `npm run server`: start it and leave it running, for a manual sign-in.
if (import.meta.url === `file://${process.argv[1]}`) {
  const s = await startServer();
  console.log(`Test app (${s.config.protocol}) at ${s.url}/ ; results in ${s.config.outDir}`);
  if (s.config.protocol === "saml") console.log(`SP metadata: ${s.url}/saml/metadata`);
}

