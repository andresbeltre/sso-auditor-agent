// Regenerates the synthetic HAR fixtures in fixtures/har/. Deterministic; fake people and
// example domains only. Run: node scripts/gen-har-fixtures.mjs
// The HAR* marker strings are fake secrets that tests assert never appear in tool output.
import { writeFileSync, mkdirSync } from "node:fs";
import { deflateRawSync } from "node:zlib";
import { fileURLToPath } from "node:url";

const OUT = fileURLToPath(new URL("../fixtures/har/", import.meta.url));
mkdirSync(OUT, { recursive: true });

const TENANT = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const OKTA = "https://dev-00000000.okta.com";
const EMAIL = "patrizia.exampleton@example.com";
const S = {
  cookie: "HARCOOKIE-sess-7a1b",
  bearer: "HARBEARER-9c2d",
  password: "HARPASS-hunter2",
  refresh: "HARREFRESH-3e4f",
  opaque: "HAROPAQUE-5a6b",
  code: "HARCODE-1c2d3e",
  code2: "HARCODE-7f8a9b",
  verifier: "HARVERIFIER-8f9a",
  secret: "HARSECRET-0b1c",
  state: "HARSTATE-4d5e",
  nonce: "HARNONCE-6f7a",
  relay: "HARRELAY-77",
  sig: "HARSIGVALUE-zz9",
  body: "HARBODY-private",
};

const b64u = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const jwt = (payload) => `${b64u({ alg: "RS256", typ: "JWT", kid: "fake-kid" })}.${b64u(payload)}.${Buffer.from(S.sig).toString("base64url")}`;

const samlResponse = (issuer, audience, acs) => `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_resp1" Version="2.0" IssueInstant="2026-11-15T10:00:00Z" Destination="${acs}">
<saml:Issuer>${issuer}</saml:Issuer>
<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
<saml:Assertion ID="_assert1" Version="2.0" IssueInstant="2026-11-15T10:00:00Z">
<saml:Issuer>${issuer}</saml:Issuer>
<ds:Signature><ds:SignedInfo/><ds:SignatureValue>${S.sig}</ds:SignatureValue></ds:Signature>
<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${EMAIL}</saml:NameID>
<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="2026-11-15T10:05:00Z" Recipient="${acs}"/></saml:SubjectConfirmation></saml:Subject>
<saml:Conditions NotBefore="2026-11-15T09:59:00Z" NotOnOrAfter="2026-11-15T10:05:00Z"><saml:AudienceRestriction><saml:Audience>${audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>
<saml:AuthnStatement AuthnInstant="2026-11-15T10:00:00Z" SessionIndex="_HARSESSIONIDX-42"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
<saml:AttributeStatement>
<saml:Attribute Name="givenName"><saml:AttributeValue>Patrizia</saml:AttributeValue></saml:Attribute>
<saml:Attribute Name="surname"><saml:AttributeValue>Exampleton</saml:AttributeValue></saml:Attribute>
<saml:Attribute Name="groups"><saml:AttributeValue>HAR-Finance-Team</saml:AttributeValue></saml:Attribute>
</saml:AttributeStatement>
</saml:Assertion>
</samlp:Response>`;

const authnRequest = (dest, acs) => `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req1" Version="2.0" IssueInstant="2026-11-15T09:59:58Z" Destination="${dest}" AssertionConsumerServiceURL="${acs}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"><saml:Issuer>https://sp.example.com/saml/metadata</saml:Issuer><samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/></samlp:AuthnRequest>`;

const b64 = (s) => Buffer.from(s).toString("base64");
const deflated = (s) => deflateRawSync(Buffer.from(s)).toString("base64");

const hdr = (pairs) => Object.entries(pairs).map(([name, value]) => ({ name, value }));
const noiseReq = { Cookie: `session=${S.cookie}; theme=dark`, "User-Agent": "Mozilla/5.0 (fake)" };
const noiseRes = { "Set-Cookie": `session=${S.cookie}; HttpOnly; Secure`, "Content-Type": "text/html" };

let clock = Date.parse("2026-11-15T09:59:50Z");
function entry(method, url, status, { postData, location, body, mime = "text/html", reqHeaders = {}, resHeaders = {} } = {}) {
  clock += 1000;
  return {
    startedDateTime: new Date(clock).toISOString(),
    time: 42,
    request: {
      method,
      url,
      httpVersion: "HTTP/2",
      headers: hdr({ ...noiseReq, ...reqHeaders }),
      cookies: [{ name: "session", value: S.cookie }],
      queryString: [...new URL(url).searchParams].map(([name, value]) => ({ name, value })),
      ...(postData ? { postData } : {}),
      headersSize: -1,
      bodySize: postData?.text?.length ?? 0,
    },
    response: {
      status,
      statusText: "",
      httpVersion: "HTTP/2",
      headers: hdr({ ...noiseRes, ...(location ? { Location: location } : {}), ...resHeaders }),
      cookies: [{ name: "session", value: S.cookie }],
      content: { size: body?.length ?? 0, mimeType: mime, ...(body !== undefined ? { text: body } : {}) },
      redirectURL: location ?? "",
      headersSize: -1,
      bodySize: body?.length ?? 0,
    },
    cache: {},
    timings: { send: 1, wait: 40, receive: 1 },
  };
}
const apiNoise = () =>
  entry("GET", `https://api.example.net/v1/orders?owner=${encodeURIComponent(EMAIL)}`, 200, {
    reqHeaders: { Authorization: `Bearer ${S.bearer}` },
    mime: "application/json",
    body: JSON.stringify({ owner: "Patrizia Exampleton", note: S.body }),
  });
const har = (entries) => JSON.stringify({ log: { version: "1.2", creator: { name: "synthetic", version: "1" }, entries } }, null, 1);
const form = (o) => new URLSearchParams(o).toString();
function multipart(fields) {
  const boundary = "----HarFixtureBoundary";
  const text = Object.entries(fields)
    .map(([k, v]) => `--${boundary}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`)
    .join("") + `--${boundary}--\r\n`;
  return { mimeType: `multipart/form-data; boundary=${boundary}`, text };
}
clock = Date.parse("2026-11-15T09:59:50Z");

// 1. SAML POST binding (urlencoded + multipart with text + multipart with params only).
const OKTA_ISSUER = "http://www.okta.com/exkHARFAKE0000000";
const ENTRA_ISSUER = `https://sts.windows.net/${TENANT}/`;
writeFileSync(OUT + "saml-post.har", har([
  entry("GET", "https://sp.example.com/dashboard", 200, { body: "<html>Welcome Patrizia Exampleton</html>" }),
  entry("POST", "https://sp.example.com/saml/acs", 302, {
    postData: {
      mimeType: "application/x-www-form-urlencoded",
      text: form({ SAMLResponse: b64(samlResponse(OKTA_ISSUER, "https://sp.example.com/saml/metadata", "https://sp.example.com/saml/acs")), RelayState: S.relay }),
    },
    location: "https://sp.example.com/dashboard",
  }),
  entry("POST", "https://adfs.example.com/adfs/ls/", 200, {
    postData: multipart({ SAMLRequest: b64(authnRequest("https://adfs.example.com/adfs/ls/", "https://sp.example.com/saml/acs")), RelayState: S.relay }),
    body: "<html>sign in form</html>",
  }),
  entry("POST", "https://sp2.example.com/saml/acs", 302, {
    postData: {
      mimeType: "multipart/form-data; boundary=----HarFixtureBoundary",
      params: [
        { name: "SAMLResponse", value: b64(samlResponse(ENTRA_ISSUER, "https://sp2.example.com/saml/metadata", "https://sp2.example.com/saml/acs")) },
        { name: "RelayState", value: S.relay },
      ],
    },
    location: "https://sp2.example.com/home",
  }),
  apiNoise(),
]));

// 2. SAML redirect binding (DEFLATE) to Entra, plus a Ping endpoint with plain base64.
clock = Date.parse("2026-11-15T09:59:50Z");
const entraSso = `https://login.microsoftonline.com/${TENANT}/saml2`;
const redirectUrl = `${entraSso}?${form({ SAMLRequest: deflated(authnRequest(entraSso, "https://sp.example.com/saml/acs")), RelayState: S.relay, SigAlg: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", Signature: Buffer.from(S.sig).toString("base64") })}`;
const pingSso = "https://sso.example.org/idp/SSO.saml2";
writeFileSync(OUT + "saml-redirect.har", har([
  entry("GET", "https://sp.example.com/login", 302, { location: redirectUrl }),
  entry("GET", redirectUrl, 200, { body: "<html>Entra sign-in page</html>" }),
  entry("GET", `${pingSso}?${form({ SAMLRequest: b64(authnRequest(pingSso, "https://sp.example.com/saml/acs")) })}`, 200, { body: "<html>Ping sign-in</html>" }),
  apiNoise(),
]));

// 3. OIDC: Google authorize with fragment response, Entra form_post, token endpoint, Okta refresh.
clock = Date.parse("2026-11-15T09:59:50Z");
const googleIdToken = jwt({ iss: "https://accounts.google.com", aud: "1234-fake.apps.googleusercontent.com", sub: "110000000000HARSUB01", email: EMAIL, name: "Patrizia Exampleton", nonce: S.nonce, iat: 1763200000, exp: 1763203600 });
const entraIdToken = jwt({ iss: `https://login.microsoftonline.com/${TENANT}/v2.0`, aud: "11111111-aaaa-4bbb-8ccc-222222222222", sub: "HARSUBentra-xyz", oid: "33333333-dddd-4eee-8fff-444444444444", preferred_username: EMAIL, name: "Patrizia Exampleton", tid: TENANT, iat: 1763200000, exp: 1763203600 });
const entraAccess = jwt({ iss: `https://sts.windows.net/${TENANT}/`, aud: "api://example-api", sub: "HARSUBentra-xyz", upn: EMAIL, scp: "read", iat: 1763200000, exp: 1763203600 });
const googleAuth = `https://accounts.google.com/o/oauth2/v2/auth?${form({ client_id: "1234-fake.apps.googleusercontent.com", response_type: "code id_token", redirect_uri: "https://app.example.com/callback", scope: "openid email", state: S.state, nonce: S.nonce, login_hint: EMAIL })}`;
writeFileSync(OUT + "oidc-code-id-token.har", har([
  entry("GET", googleAuth, 302, { location: `https://app.example.com/callback#${form({ code: S.code, id_token: googleIdToken, state: S.state })}` }),
  entry("POST", "https://app.example.com/signin-oidc", 302, {
    postData: { mimeType: "application/x-www-form-urlencoded", text: form({ code: S.code2, id_token: entraIdToken, state: S.state, session_state: "HARSESSIONSTATE-1" }) },
    location: "https://app.example.com/",
  }),
  entry("POST", `https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/token`, 200, {
    postData: { mimeType: "application/x-www-form-urlencoded", text: form({ grant_type: "authorization_code", code: S.code2, code_verifier: S.verifier, client_id: "11111111-aaaa-4bbb-8ccc-222222222222", client_secret: S.secret, redirect_uri: "https://app.example.com/signin-oidc" }) },
    mime: "application/json",
    body: JSON.stringify({ token_type: "Bearer", expires_in: 3599, access_token: entraAccess, refresh_token: S.refresh, id_token: entraIdToken }),
  }),
  entry("POST", `${OKTA}/oauth2/default/v1/token`, 200, {
    postData: { mimeType: "application/x-www-form-urlencoded", text: form({ grant_type: "refresh_token", refresh_token: S.refresh, client_id: "0oaHARFAKE" }) },
    mime: "application/json",
    body: JSON.stringify({ token_type: "Bearer", access_token: S.opaque, refresh_token: S.refresh }),
  }),
  apiNoise(),
]));

// 4. Errors: OIDC error redirect, Okta 403 page, Entra 200 page with an AADSTS code, ADFS 500.
clock = Date.parse("2026-11-15T09:59:50Z");
writeFileSync(OUT + "error-redirect.har", har([
  entry("GET", `https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/authorize?${form({ client_id: "11111111-aaaa-4bbb-8ccc-222222222222", response_type: "code", redirect_uri: "https://app.example.com/callback", state: S.state })}`, 302, {
    location: `https://app.example.com/callback?${form({ error: "access_denied", error_description: `AADSTS50105: The signed in user Patrizia Exampleton ('${EMAIL}') is not assigned to a role for the application. Trace ID: 0000aaaa-11bb-22cc-33dd-444444eeeeee`, state: S.state })}`,
  }),
  entry("GET", `https://app.example.com/callback?${form({ error: "access_denied", error_description: `AADSTS50105: The signed in user Patrizia Exampleton ('${EMAIL}') is not assigned to a role for the application. Trace ID: 0000aaaa-11bb-22cc-33dd-444444eeeeee`, state: S.state })}`, 200, { body: "<html>Sign-in failed for Patrizia Exampleton</html>" }),
  entry("GET", `${OKTA}/app/example_app/exkHARFAKE0000000/sso/saml`, 403, { body: "<html>Patrizia Exampleton is not assigned. E0000006</html>" }),
  entry("GET", `https://login.microsoftonline.com/${TENANT}/oauth2/authorize?${form({ client_id: "55555555-aaaa-4bbb-8ccc-666666666666", redirect_uri: "https://wrong.example.com/cb", response_type: "code" })}`, 200, { body: "<html><div>AADSTS50011: The redirect URI 'https://wrong.example.com/cb' specified in the request does not match. Hello Patrizia Exampleton</div></html>" }),
  entry("GET", "https://adfs.example.com/adfs/ls/?wa=wsignin1.0&wtrealm=urn%3Aexample%3Asp", 500, { body: "<html>An error occurred. MSIS7012 for Patrizia Exampleton</html>" }),
  apiNoise(),
]));

// 5. Noise only: password login, bearer API calls, cookies, a 404 on a non-IdP host.
clock = Date.parse("2026-11-15T09:59:50Z");
writeFileSync(OUT + "noise.har", har([
  entry("POST", "https://app.example.com/api/login", 200, {
    postData: { mimeType: "application/x-www-form-urlencoded", text: form({ username: EMAIL, password: S.password }) },
    mime: "application/json",
    body: JSON.stringify({ session_token: S.cookie, user: "Patrizia Exampleton" }),
  }),
  apiNoise(),
  entry("GET", "https://api.example.net/v1/missing?code=HARCODE-noise", 404, { reqHeaders: { Authorization: `Bearer ${S.bearer}` }, body: "not found" }),
  entry("GET", "https://cdn.example.net/app.js", 200, { mime: "application/javascript", body: "var x=1;" }),
]));
console.log("HAR fixtures written to", OUT);
