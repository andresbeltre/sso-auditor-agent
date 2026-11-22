# Install in OpenAI Codex

> **Untested — written from Codex's official docs ([learn.chatgpt.com/docs/extend/mcp](https://learn.chatgpt.com/docs/extend/mcp?surface=cli)).** Nobody has confirmed these steps in Codex yet. If you do, please open an issue or pull request.

> **Pre-release:** `@sso-auditor/mcp` is not published to npm yet, so the `npx` config below won't start the server until it is. Use [From source](#from-source-works-today) for now.

The Codex CLI, the IDE extension and the Codex app share one configuration, so this setup works in all three. Requires Node.js 20 or later.

## Option A: `codex mcp add`

```bash
codex mcp add sso-auditor -- npx -y @sso-auditor/mcp
```

With an environment variable:

```bash
codex mcp add sso-auditor --env SSO_AUDITOR_ALLOWED_DIRS=/Users/you/sso-cases -- npx -y @sso-auditor/mcp
```

## Option B: edit `config.toml`

User config: `~/.codex/config.toml`. A project can have its own `.codex/config.toml` (trusted projects only).

```toml
[mcp_servers.sso-auditor]
command = "npx"
args = ["-y", "@sso-auditor/mcp"]
startup_timeout_sec = 30

[mcp_servers.sso-auditor.env]
SSO_AUDITOR_ALLOWED_DIRS = "/Users/you/sso-cases"
```

`startup_timeout_sec` (default 10) gives `npx` time to download the package on first start. The `env` table is optional. `SSO_AUDITOR_MASK` turns masking off; read [docs/privacy.md](../privacy.md) first.

## From source (works today)

```bash
git clone https://github.com/andresbeltre/sso-auditor-agent.git
cd sso-auditor-agent
npm install
npm run build
npm run check:mcp   # should print: MCP ROUNDTRIP OK (<n> tools)
codex mcp add sso-auditor -- node "$PWD/packages/mcp/dist/stdio.js"
```

Or in `config.toml`:

```toml
[mcp_servers.sso-auditor]
command = "node"
args = ["/Users/you/sso-auditor-agent/packages/mcp/dist/stdio.js"]
```

## Which files it can read

Paths must be absolute. Codex's MCP docs don't say whether Codex shares MCP roots. If the app supports MCP roots, the server reads only inside the folders the app shares, and refuses every read until it has them; if the app supports roots but shares no folders, every read is refused with "the client shared no folders (MCP roots)". If the app does not support roots, the server can read any absolute path your user account can read. Set `SSO_AUDITOR_ALLOWED_DIRS` to limit it either way. Details: [docs/privacy.md](../privacy.md#path-rules).

## Verify

1. Run `codex mcp list`, or `/mcp` in the Codex CLI or the app's composer: `sso-auditor` should be listed. In the IDE extension, after adding a server through the gear menu > **MCP servers**, choose **Restart extension**.
2. Ask, with the absolute path of your clone:

   > Use the sso-auditor tools to audit /Users/you/sso-auditor-agent/fixtures/okta/saml-response-audience-mismatch.xml against /Users/you/sso-auditor-agent/fixtures/okta/sp-metadata.xml.

3. Approve the tool calls if asked. You should see `load_artifact`, `parse_saml_response`, `parse_sp_metadata` and `compare_metadata`, and an answer naming an **audience mismatch**: the assertion's audience is `https://app.example.com/` (trailing slash) but the SP entity ID is `https://app.example.com`. The NameID appears masked as `s***@example.org`.

## Troubleshooting

- **Server times out on start:** raise `startup_timeout_sec`.
- **Before publish, `npx` fails with a 404 from npm:** use From source.
- **IDE extension or app doesn't show the server:** restart it after changing the config.
- **"the client shared no folders (MCP roots)" or "outside the folders the client shared (MCP roots)":** the app supports MCP roots and the file is not inside a folder it shares. Open the file's folder as the workspace or project, or move the file into it.
- **"only absolute paths are accepted":** give the full path.

## Sources

- Codex MCP (CLI): https://learn.chatgpt.com/docs/extend/mcp?surface=cli (`codex mcp add` syntax, `~/.codex/config.toml`, `[mcp_servers.<name>]` fields, `startup_timeout_sec`, `codex mcp list`, `/mcp`). The old URL https://developers.openai.com/codex/mcp redirects here.
- Codex MCP (IDE extension): https://learn.chatgpt.com/docs/extend/mcp?surface=ide (MCP servers settings, Restart extension)
