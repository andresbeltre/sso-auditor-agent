# @sso-auditor/mcp

An MCP (Model Context Protocol) server that gives an AI app the SSO/SAML/OIDC diagnostic tools from `@sso-auditor/core`. It speaks stdio.

```
npx -y @sso-auditor/mcp
```

> Not yet published to npm. The package must be published before `npx` works. Until then, build from source (`npm install && npm run build`) and point your app at `node <repo>/packages/mcp/dist/stdio.js`.

## Install

**Claude Code**

```
claude mcp add sso-auditor -- npx -y @sso-auditor/mcp
```

Or use the plugin, which also adds the `sso-audit` skill:

```
/plugin marketplace add andresbeltre/sso-auditor-agent
/plugin install sso-auditor@sso-auditor
```

**Other apps** that use the `mcpServers` config shape (Claude Desktop, Cursor and similar):

```json
{ "mcpServers": { "sso-auditor": { "command": "npx", "args": ["-y", "@sso-auditor/mcp"] } } }
```

Per-app install pages will come in `docs/install` later. No app other than the ones above is claimed as tested.

## What it provides

- **Tools:** all the diagnostic tools from `@sso-auditor/core` (10 today), for example `lookup_error_code`.
- **Prompts:** `triage_screenshot`, `audit_files`, `next_evidence`.
- **Instructions:** the core audit method is sent to the client as the server `instructions`.

## Data

The server runs locally over stdio and makes no network calls. Tool results are returned to your AI app. Masking and path loading arrive in a later release, so today any content you paste reaches your AI provider.

## Dependencies

Uses `@modelcontextprotocol/sdk` (MIT). Full docs come in a later phase.
