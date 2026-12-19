// Self-test for the live harness: run signin.mjs against two mock IdPs on
// this machine, so a broken harness is caught before anyone spends time in a
// real tenant. It proves the plumbing (browser driver, test app, artifact
// capture, verify), not any vendor's behaviour.
//
//   npm run selftest
//
// Cases:
//   saml-ok         mock SAML IdP signs a correct assertion        -> pass
//   saml-audience   mock IdP sends the wrong audience              -> the app rejects it, verify fails it
//   oidc-ok         oidc-provider (a certified OpenID Provider) on HTTPS -> pass
import { createServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID, generateKeyPairSync } from "node:crypto";
import selfsigned from "selfsigned";
import { SignedXml } from "xml-crypto";
import Provider from "oidc-provider";
import { runSignIn } from "./signin.mjs";

const USER = "selftest.user@example.test";
const PASSWORD = "selftest-password"; // the mock IdPs accept any password
const SP_ENTITY_ID = "urn:sso-integration-agent:live-test";
const tmp = mkdtempSync(join(tmpdir(), "live-selftest-"));

const listen = (server, scheme = "http") =>
  new Promise((r) => server.listen(0, "127.0.0.1", () => r(`${scheme}://127.0.0.1:${server.address().port}`)));
const readBody = (req) =>
  new Promise((r) => {
    let d = "";
    req.on("data", (c) => (d += c));
    req.on("end", () => r(d));
  });
const pemBody = (pem) => pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
const esc = (s) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");

// ---------- mock SAML IdP ----------
async function startMockSamlIdp({ audience }) {
  const pems = await selfsigned.generate([{ name: "commonName", value: "mock-idp" }], { days: 2, keySize: 2048 });
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, base);
    if (req.method === "GET" && url.pathname === "/sso") {
      // Two-page sign-in like Okta and Entra: identifier first, then password.
      const step = url.searchParams.get("step") ?? "id";
      const keep = url.search;
      if (step === "id") {
        return res.end(`<!doctype html><form method="get" action="/sso"><input type="hidden" name="step" value="pw">` +
          [...url.searchParams].map(([k, v]) => `<input type="hidden" name="${esc(k)}" value="${esc(v)}">`).join("") +
          `<input name="username" type="email"><button type="submit">Next</button></form>`);
      }
      return res.end(`<!doctype html><form method="post" action="/sso${esc(keep)}"><input name="password" type="password"><button type="submit">Sign in</button></form>`);
    }
    if (req.method === "POST" && url.pathname === "/sso") {
      await readBody(req);
      const user = url.searchParams.get("username") ?? USER;
      const now = new Date();
      const later = new Date(now.getTime() + 5 * 60_000);
      const id = `_${randomUUID()}`;
      const assertion =
        `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${id}" Version="2.0" IssueInstant="${now.toISOString()}">` +
        `<saml:Issuer>${base}/metadata</saml:Issuer>` +
        `<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${esc(user)}</saml:NameID>` +
        `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="${later.toISOString()}" Recipient="https://localhost:8443/saml/acs"/></saml:SubjectConfirmation></saml:Subject>` +
        `<saml:Conditions NotBefore="${now.toISOString()}" NotOnOrAfter="${later.toISOString()}"><saml:AudienceRestriction><saml:Audience>${esc(audience)}</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
        `<saml:AuthnStatement AuthnInstant="${now.toISOString()}" SessionIndex="${id}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>` +
        `<saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>${esc(user)}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>` +
        `</saml:Assertion>`;
      const sig = new SignedXml({
        privateKey: pems.private,
        publicCert: pems.cert,
        signatureAlgorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        canonicalizationAlgorithm: "http://www.w3.org/2001/10/xml-exc-c14n#",
      });
      sig.addReference({
        xpath: "//*[local-name(.)='Assertion']",
        digestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256",
        transforms: ["http://www.w3.org/2000/09/xmldsig#enveloped-signature", "http://www.w3.org/2001/10/xml-exc-c14n#"],
      });
      sig.computeSignature(assertion, { location: { reference: "//*[local-name(.)='Issuer']", action: "after" } });
      const response =
        `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_${randomUUID()}" Version="2.0" IssueInstant="${now.toISOString()}" Destination="https://localhost:8443/saml/acs">` +
        `<saml:Issuer>${base}/metadata</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>` +
        sig.getSignedXml() +
        `</samlp:Response>`;
      const b64 = Buffer.from(response).toString("base64");
      return res.end(`<!doctype html><body onload="document.forms[0].submit()"><form method="post" action="https://localhost:8443/saml/acs"><input type="hidden" name="SAMLResponse" value="${b64}"></form></body>`);
    }
    res.writeHead(404).end();
  });
  const base = await listen(server);
  const metadata =
    `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="${base}/metadata">` +
    `<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
    `<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${pemBody(pems.cert)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` +
    `<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>` +
    `<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="${base}/sso"/>` +
    `</md:IDPSSODescriptor></md:EntityDescriptor>`;
  const metadataPath = join(tmp, `idp-metadata-${server.address().port}.xml`);
  writeFileSync(metadataPath, metadata);
  return { metadataPath, close: () => new Promise((r) => server.close(r)) };
}

// ---------- OpenID Provider (oidc-provider, dev interactions) over HTTPS ----------
async function startOidcProvider() {
  const tls = await selfsigned.generate([{ name: "commonName", value: "127.0.0.1" }], {
    days: 2,
    keySize: 2048,
    extensions: [{ name: "subjectAltName", altNames: [{ type: 7, ip: "127.0.0.1" }] }],
  });
  const caFile = join(tmp, "op-ca.pem");
  writeFileSync(caFile, tls.cert);
  const server = createHttpsServer({ key: tls.private, cert: tls.cert });
  const issuer = await listen(server, "https");
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const provider = new Provider(issuer, {
    clients: [{
      client_id: "selftest-client",
      client_secret: "selftest-secret-not-a-real-one",
      redirect_uris: ["https://localhost:8443/oidc/callback"],
      grant_types: ["authorization_code"],
      response_types: ["code"],
    }],
    jwks: { keys: [privateKey.export({ format: "jwk" })] },
    claims: { email: ["email"], profile: ["name"] },
    findAccount: (_ctx, id) => ({ accountId: id, claims: () => ({ sub: id, email: id, name: "Selftest User" }) }),
    features: { devInteractions: { enabled: true } },
    cookies: { keys: ["selftest-cookie-key"] },
  });
  provider.proxy = false;
  server.on("request", provider.callback());
  return { issuer, caFile, close: () => new Promise((r) => server.close(r)) };
}

// ---------- run ----------
const base = { ...process.env, LIVE_USERNAME: USER, LIVE_PASSWORD: PASSWORD, LIVE_SP_ENTITY_ID: SP_ENTITY_ID };
const cases = [
  {
    name: "saml-ok",
    expect: { app: true, verdict: "working" },
    async run() {
      const idp = await startMockSamlIdp({ audience: SP_ENTITY_ID });
      try {
        return await runSignIn({ ...base, LIVE_TARGET: "okta-saml", LIVE_IDP_METADATA: idp.metadataPath, LIVE_NAME_ID_FORMAT: "email", LIVE_OUT_DIR: join(tmp, "saml-ok") });
      } finally { await idp.close(); }
    },
  },
  {
    name: "saml-audience",
    expect: { app: false, verdict: "broken", failing: "audience" },
    async run() {
      const idp = await startMockSamlIdp({ audience: "urn:some-other-app" });
      try {
        return await runSignIn({ ...base, LIVE_TARGET: "okta-saml", LIVE_IDP_METADATA: idp.metadataPath, LIVE_NAME_ID_FORMAT: "email", LIVE_OUT_DIR: join(tmp, "saml-audience") });
      } finally { await idp.close(); }
    },
  },
  {
    name: "oidc-ok",
    expect: { app: true, verdict: "working" },
    async run() {
      const op = await startOidcProvider();
      try {
        return await runSignIn({ ...base, LIVE_TARGET: "okta-oidc", LIVE_ISSUER: op.issuer, LIVE_CLIENT_ID: "selftest-client", LIVE_CLIENT_SECRET: "selftest-secret-not-a-real-one", LIVE_EXTRA_CA_FILE: op.caFile, LIVE_OUT_DIR: join(tmp, "oidc-ok") });
      } finally { await op.close(); }
    },
  },
];

let failed = 0;
for (const c of cases) {
  const s = await c.run();
  const fails = (s.verify?.checks ?? []).filter((k) => k.status === "fail");
  const problems = [];
  if (Boolean(s.app?.ok) !== c.expect.app) problems.push(`app ${s.app?.ok ? "accepted" : "rejected"} the sign-in (${s.app?.error ?? s.error ?? "ok"})`);
  if (s.verify?.verdict !== c.expect.verdict) problems.push(`verify verdict ${s.verify?.verdict ?? "not run"}, expected ${c.expect.verdict}`);
  if (c.expect.failing && !fails.some((k) => k.id.includes(c.expect.failing))) problems.push(`no failing ${c.expect.failing} check (failing: ${fails.map((k) => k.id).join(", ") || "none"})`);
  if (problems.length === 0) console.log(`PASS ${c.name}: app ${s.app?.ok ? "accepted" : "rejected"}, verdict ${s.verify.verdict}`);
  else {
    failed++;
    console.log(`FAIL ${c.name}: ${problems.join("; ")}`);
    for (const k of s.verify?.checks ?? []) if (k.status !== "pass") console.log(`    ${k.status} ${k.id}: ${k.detail}`);
    console.log(`    output: ${s.outDir}`);
  }
}
console.log(failed ? `SELFTEST FAILED (${failed} of ${cases.length})` : `SELFTEST PASSED (${cases.length} cases)`);
process.exit(failed ? 1 : 0);
