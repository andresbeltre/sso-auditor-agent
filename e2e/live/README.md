# Live-tenant tests

A test app and a browser driver for proving the setup and verify workflow against real identity providers. The test app (`server.mjs`) is a SAML service provider and an OIDC client in one HTTPS server on `https://localhost:8443`. The driver (`signin.mjs`) signs a test user in through the IdP's real sign-in page, then runs `sso-auditor verify` on what the app received.

The test app does what a real app does with a sign-in. `@node-saml/node-saml` checks the SAML signature, audience, issuer and time window. `openid-client` checks the ID token's signature, issuer, audience, nonce and expiry, with PKCE. A run passes only when the app accepts the sign-in **and** verify's verdict is `working`.

The IdP never needs to reach localhost. The SAML response is posted by the browser, and the OIDC code exchange goes from this machine to the IdP.

The full protocol for testers, including which accounts are needed and what to record, is in [docs/testing/live-tenants.md](../../docs/testing/live-tenants.md).

## Setup

```bash
npm ci && npm run build        # from the repo root: the harness uses packages/*/dist
cd e2e/live && npm install
npm run selftest               # mock IdPs on this machine; must print SELFTEST PASSED
```

`npm run selftest` runs the whole harness against a mock SAML IdP that signs with `xml-crypto`, and against `oidc-provider` on HTTPS. It has three cases: SAML that works, SAML with the wrong audience (the app must reject it and verify must fail the audience check), and OIDC that works. It proves the plumbing, not any vendor's behaviour.

If Playwright's own browser isn't installed, set `LIVE_CHROMIUM_PATH` to a Chromium binary. In Claude Code cloud sessions that's `/opt/pw-browsers/chromium`.

## Running against a tenant

| Variable | For | Meaning |
|---|---|---|
| `LIVE_TARGET` | all | `entra-saml`, `entra-oidc`, `okta-saml`, `okta-oidc` or `google-saml` |
| `LIVE_USERNAME`, `LIVE_PASSWORD` | all | the IdP **test user** (never an admin). Set them in the environment; never put them in a file in the repo or paste them in chat |
| `LIVE_IDP_METADATA` | SAML | path to the IdP metadata XML downloaded from the console |
| `LIVE_SP_ENTITY_ID` | SAML | default `urn:sso-integration-agent:live-test` |
| `LIVE_NAME_ID_FORMAT` | SAML | e.g. `email` |
| `LIVE_ISSUER`, `LIVE_CLIENT_ID` | OIDC | from the app's handoff values |
| `LIVE_CLIENT_SECRET` | OIDC | web apps only; a secret, same rules as the password |
| `LIVE_PORT` | all | default `8443` |
| `LIVE_OUT_DIR` | all | default `out/<target>-<time>` (git-ignored) |

```bash
LIVE_TARGET=okta-saml npm run plan            # the runbook, with this app's values filled in
# ...follow it in the admin console, download the IdP metadata...
LIVE_TARGET=okta-saml LIVE_IDP_METADATA=~/okta-idp.xml npm run signin
```

`npm run server` starts the test app alone, for a sign-in by hand. Its SP metadata is at `/saml/metadata`.

Each run writes these files to the output directory:

- a screenshot of every page;
- what the app received: `saml-response.xml`, or `openid-configuration.json` and `id-token.jwt`;
- `summary.json`, holding the app's result and verify's full result.

These files hold the test user's identity. Keep them out of commits and PRs: quote check results, not tokens or assertions.

A sign-in that stops at MFA, a consent screen the driver doesn't recognise, or a "more information required" page fails after two minutes. The screenshots show where it stopped. Fix the tenant (see the protocol) rather than the driver.
