# Entra ID live test, run by an agent through MCP

Use this route to have an agent set up the Entra ID integration, test it and clean up, end to end. The agent makes its changes through **Microsoft MCP Server for IT Admins**, Microsoft's own MCP server for Entra. You sign in to that server once and approve each change it makes. The test sign-in and `verify` run through the harness in [`e2e/live`](../../e2e/live/README.md). The general protocol, results template included, is [live-tenants.md](live-tenants.md).

Sources:
- [MCP server overview](https://learn.microsoft.com/en-us/graph/mcp-server/overview)
- [MCP server get-started](https://learn.microsoft.com/en-us/graph/mcp-server/get-started)
- [SAML SSO via Microsoft Graph](https://learn.microsoft.com/en-us/graph/application-saml-sso-configure-api)
- [Graph permissions blocked for agents](https://learn.microsoft.com/en-us/graph/api/resources/agentid-platform-overview#microsoft-graph-permissions-blocked-for-agents)
- [Mandatory MFA](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-mandatory-multifactor-authentication)
- [Security defaults](https://learn.microsoft.com/en-us/entra/fundamentals/security-defaults)
- [Create a user](https://learn.microsoft.com/en-us/entra/fundamentals/how-to-create-delete-users)

## Why Claude Code, on your computer

- Write actions through this MCP server need a client that supports MCP elicitation, so that you can confirm each change. Microsoft lists **Claude Code** as supporting write actions.
- The claude.ai web, desktop and mobile chat apps get read tools only.
- Claude Code also needs no app registration: it identifies itself with a Client ID Metadata Document, and Microsoft registers it as an agent identity.
- Running it on your computer means the sign-in, its MFA and the confirmations all happen on your screen.

## What you set up (once)

### 1. A tenant where you're an admin

- Sign in to the Microsoft Entra admin center (entra.microsoft.com) with your account.
- You need Global Administrator, or Cloud Application Administrator, in a tenant you can use for testing. The person who creates a tenant is its Global Administrator.
- Use a test tenant, not a tenant people depend on. Step 3 turns off security defaults, and that would weaken a real tenant.
- If your account has no tenant of its own (for example, a personal Microsoft account), create a free Azure account. That creates one.

### 2. A test user

You create this user so that its password never passes through the agent. It also has to be you: Microsoft blocks `User.ReadWrite.All` for agent identities.

1. Go to **Entra ID > Users**, then **New user > Create new user**.
2. Use a name like `sso-live-test`. Untick **Auto-generate password** and type a password. Give it no admin roles.
3. Sign in once as that user in a private browser window, at myapplications.microsoft.com, and set the permanent password if asked.

### 3. No MFA for the test user

The harness types a password; it can't answer an MFA prompt.

In this test tenant:
1. Go to **Entra ID > Overview > Properties**.
2. Select **Manage security defaults**.
3. Set **Security defaults** to **Disabled**.

If the tenant has Conditional Access policies that require MFA, exclude the test user from them instead.

Microsoft's mandatory MFA still applies to admins signing in to the Azure portal and the Entra admin center, so your own admin sign-ins keep MFA. Per Microsoft, it doesn't apply to users signing in to other apps. So the test user signing in to the test app needs no MFA.

### 4. Claude Code with the repo

On your computer, with Node 20 or later:

```bash
git clone https://github.com/andresbeltre/sso-auditor-agent && cd sso-auditor-agent
git checkout test/live-tenant-harness
npm ci && npm run build
cd e2e/live && npm install && npx playwright install chromium && npm run selftest   # must print SELFTEST PASSED
cd ../..
```

### 5. Connect the Microsoft MCP server

```bash
claude mcp add --transport http it-admin-mcp https://mcp.svc.cloud.microsoft/admin
```

1. Start `claude` in the repo, run `/mcp`, select `it-admin-mcp`, and sign in as the admin. Complete MFA.
2. When asked, select **Consent on behalf of your organization**. This grants the two required permissions, `MCP.Server.Access` and `User.Read`.
3. Grant the delegated Microsoft Graph permissions that the setup needs:

   | Permission | For |
   |---|---|
   | `Application.ReadWrite.All` | creating the test apps and their service principals, setting their SAML/OIDC settings, adding the signing certificate or client secret, and deleting them afterwards |
   | `AppRoleAssignment.ReadWrite.All` | assigning the test user to the app |
   | `Policy.Read.All`, `Policy.ReadWrite.ApplicationConfiguration` | the claims mapping policy that sets the NameID to the email address |
   | `User.Read.All` | finding the test user to assign |

   Microsoft's SAML-via-Graph tutorial lists the first four, plus `User.ReadWrite.All`, which isn't needed here because you create the user. None of the five is on Microsoft's list of delegated permissions blocked for agents.

   Grant them either way:
   - on Claude Code's **Agent identity** page in the Entra admin center;
   - or when the agent asks through the server's `request_access` tool, by approving the consent prompt.

### 6. The test user's credentials, in your shell only

Before starting `claude`, in the same terminal:

```bash
export LIVE_USERNAME='sso-live-test@<your-tenant-domain>'
read -rs LIVE_PASSWORD && export LIVE_PASSWORD   # typed, not echoed, not saved
```

Never put them in a file in the repo or in chat. The harness reads them from the environment.

Then start `claude` in the repo and ask it to "run the Entra live test in docs/testing/entra-mcp.md".

## What the agent does

Every Graph write is shown to you for confirmation before it runs.

**SAML (`entra-saml`)**
1. `LIVE_TARGET=entra-saml LIVE_NAME_ID_FORMAT=email npm run plan` in `e2e/live`. This is the runbook, and the values the app has to have.
2. Create the app from the non-gallery application template (`POST /applicationTemplates/{id}/instantiate`). Set the service principal's `preferredSingleSignOnMode` to `saml`. Set the application's identifier to `urn:sso-integration-agent:live-test` and its reply URL to `https://localhost:8443/saml/acs`.
3. Add a claims mapping policy for an email NameID, and assign it to the service principal.
4. Add a SAML signing certificate (`addTokenSigningCertificate`) and assign the test user.
5. Download the app's federation metadata. Run `verify` before sign-in: the expected verdict is `ready-to-test`.
6. `npm run signin` with `LIVE_IDP_METADATA` set to that file: the app must accept the sign-in and `verify` must say `working`.
7. **Negative test:** change the identifier to add a trailing slash, then sign in again. Expect Entra to refuse (AADSTS) or the app to reject the response, and expect `verify` or `triage_error` to name the cause. Then put the identifier back.
8. Compare each step of the runbook with what the Graph objects show (field names and values), and record the results.

**OIDC (`entra-oidc`)**
1. `LIVE_TARGET=entra-oidc npm run plan`.
2. Create an app registration: single tenant, web redirect URI `https://localhost:8443/oidc/callback`. Add a client secret.
   - Graph returns the secret once, to the agent. The agent puts it in `LIVE_CLIENT_SECRET` for its own commands only, never in a file or the results. It lives only as long as the test app, which step 4 deletes.
   - Assign the test user.
3. `npm run signin` with `LIVE_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0` and `LIVE_CLIENT_ID`. Then a negative test: a redirect URI with a different port.
4. **Cleanup:** delete both apps, their service principals, and the claims mapping policy.

## What this route doesn't prove

Graph calls skip the admin center. So this run proves the integration and the checks: the values, the certificate, the sign-in, `verify` and triage. It doesn't prove the console menu paths in the `entra-saml` and `entra-oidc` guides. Those stay `vendor-docs` until someone also follows the runbook in the admin center and records `matched` or `differs` for each step. That takes about ten minutes and can be done by an agent in your own signed-in browser.
