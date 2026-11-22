# Install in Gemini CLI / Antigravity CLI

> **Untested — written from the official Antigravity CLI and Gemini CLI docs ([antigravity.google/docs/mcp](https://antigravity.google/docs/mcp/), [geminicli.com/docs/tools/mcp-server](https://geminicli.com/docs/tools/mcp-server/)).** Nobody has confirmed these steps in either tool yet. If you do, please open an issue or pull request.

> **Pre-release:** `@sso-auditor/mcp` is not published to npm yet, so the `npx` config below won't start the server until it is. Use [From source](#from-source-works-today) for now.

**Gemini CLI was replaced by Antigravity CLI (`agy`) on June 18, 2026**, according to geminicli.com. Both read a JSON `mcpServers` block, but from different files. Use the section for the tool you have. Requires Node.js 20 or later.

## Antigravity CLI (`agy`)

Config files:

- Global: `~/.gemini/config/mcp_config.json`
- Workspace: `<workspace>/.agents/mcp_config.json`

```json
{
  "mcpServers": {
    "sso-auditor": {
      "command": "npx",
      "args": ["-y", "@sso-auditor/mcp"]
    }
  }
}
```

Optional: `"env": { "SSO_AUDITOR_ALLOWED_DIRS": "/Users/you/sso-cases" }`, and `"timeoutSeconds"` if the first `npx` start is slow. If you used Gemini CLI before, `agy plugin import gemini` migrates its settings.

Check it: type `/mcp` in the prompt panel to open the MCP manager. Tools default to **Ask** mode, so you approve each call (or add an allow rule such as `mcp(sso-auditor/*)`).

## Gemini CLI (legacy)

Config files: `~/.gemini/settings.json` (user) or `.gemini/settings.json` (project).

```bash
gemini mcp add --scope user sso-auditor npx -- -y @sso-auditor/mcp
```

The `--` keeps `-y` from being read as a `gemini` option (the docs require `--` before the server's own flags). `--scope` defaults to `project`. Add `-e SSO_AUDITOR_ALLOWED_DIRS=/Users/you/sso-cases` for an environment variable. The equivalent `settings.json` entry:

```json
{
  "mcpServers": {
    "sso-auditor": {
      "command": "npx",
      "args": ["-y", "@sso-auditor/mcp"]
    }
  }
}
```

Don't set `"trust": true` (or `--trust`) unless you want to skip every tool-call confirmation.

Check it: `gemini mcp list`, or `/mcp` in a session. Stdio servers show as Connected only when the current folder is trusted (`gemini trust`).

## From source (works today)

```bash
git clone https://github.com/andresbeltre/sso-auditor-agent.git
cd sso-auditor-agent
npm install
npm run build
npm run check:mcp   # should print: MCP ROUNDTRIP OK (<n> tools)
```

Then use `node` and the absolute path in either config:

```json
{
  "mcpServers": {
    "sso-auditor": {
      "command": "node",
      "args": ["/Users/you/sso-auditor-agent/packages/mcp/dist/stdio.js"]
    }
  }
}
```

With Gemini CLI: `gemini mcp add --scope user sso-auditor node "$PWD/packages/mcp/dist/stdio.js"`.

## Which files it can read

Paths must be absolute. Neither tool's MCP docs say whether it shares MCP roots. If the app supports MCP roots, the server reads only inside the folders the app shares, and refuses every read until it has them; if the app supports roots but shares no folders, every read is refused with "the client shared no folders (MCP roots)". If the app does not support roots, the server can read any absolute path your user account can read. Set `SSO_AUDITOR_ALLOWED_DIRS` to limit it either way. Details: [docs/privacy.md](../privacy.md#path-rules).

## Verify

1. `/mcp` lists `sso-auditor` with its tools.
2. Ask, with the absolute path of your clone:

   > Use the sso-auditor tools to audit /Users/you/sso-auditor-agent/fixtures/okta/saml-response-audience-mismatch.xml against /Users/you/sso-auditor-agent/fixtures/okta/sp-metadata.xml.

3. Approve the tool calls. You should see `load_artifact`, `parse_saml_response`, `parse_sp_metadata` and `compare_metadata`, and an answer naming an **audience mismatch**: the assertion's audience is `https://app.example.com/` (trailing slash) but the SP entity ID is `https://app.example.com`. The NameID appears masked as `s***@example.org`.

## Troubleshooting

- **Before publish, `npx` fails with a 404 from npm:** use From source.
- **Gemini CLI shows the server as disconnected:** trust the folder (`gemini trust`).
- **"the client shared no folders (MCP roots)" or "outside the folders the client shared (MCP roots)":** the app supports MCP roots and the file is not inside a folder it shares. Open the file's folder as the workspace or project, or move the file into it.
- **"only absolute paths are accepted":** give the full path.

## Sources

- Antigravity CLI MCP: https://antigravity.google/docs/mcp/ (config file locations, `mcpServers` fields, `/mcp`, Ask mode and allow rules)
- Moving from Gemini CLI: https://antigravity.google/docs/cli/gcli-migration.md (`agy plugin import gemini`)
- Gemini CLI MCP servers: https://geminicli.com/docs/tools/mcp-server/ (retirement notice, `settings.json` locations, `gemini mcp add` syntax and default scope, `trust`, `timeout`, `gemini mcp list`)
