# Install in Claude Code

> **Tested: pending maintainer verification.** These steps follow Claude Code's official docs and the commands were checked against `claude` 2.1.325's `--help`; the end-to-end run in Claude Code has not been confirmed yet.

> **Pre-release:** `@sso-auditor/mcp` is not published to npm yet, so the `npx` commands below (and the plugin, which runs `npx`) won't start the server until it is. Use [From source](#from-source-works-today) for now.

Requires Node.js 20 or later.

## Option A: the plugin (server + `sso-audit` skill)

The plugin adds the MCP server and a skill that carries the audit workflow. In a Claude Code session:

```
/plugin marketplace add andresbeltre/sso-auditor-agent
/plugin install sso-auditor@sso-auditor
```

`/plugin install` opens the plugin's details in the `/plugin` panel, where you pick the scope and confirm. From a shell instead:

```bash
claude plugin marketplace add andresbeltre/sso-auditor-agent
claude plugin install sso-auditor@sso-auditor
```

On Claude Code 2.1.275 or later you can add the marketplace and install in one step with `/plugin install sso-auditor --marketplace andresbeltre/sso-auditor-agent` (from a shell, `claude plugin install sso-auditor --marketplace andresbeltre/sso-auditor-agent` needs 2.1.292 or later). Plugins installed from a shell load at the next start, or after `/reload-plugins`.

The plugin's server appears in `/mcp` as `plugin:sso-auditor:sso-auditor`. It runs `npx -y @sso-auditor/mcp`, so it needs the published package.

## Option B: the MCP server only

```bash
claude mcp add --transport stdio --scope user sso-auditor -- npx -y @sso-auditor/mcp
```

`--scope` is `local` (default: this project, only you), `project` (written to `.mcp.json` in the project root, shared through version control; Claude Code asks for approval before using it) or `user` (all your projects). Everything after `--` is the command that starts the server.

To restrict reads to certain folders, add `-e` (keep another option between `-e` and the server name, or the name is read as another `KEY=value` pair):

```bash
claude mcp add -e SSO_AUDITOR_ALLOWED_DIRS=/Users/you/sso-cases --transport stdio --scope user sso-auditor -- npx -y @sso-auditor/mcp
```

The same server as JSON (for `.mcp.json`, or `claude mcp add-json sso-auditor '<json>'`):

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

## From source (works today)

```bash
git clone https://github.com/andresbeltre/sso-auditor-agent.git
cd sso-auditor-agent
npm install
npm run build
npm run check:mcp   # should print: MCP ROUNDTRIP OK (<n> tools)
claude mcp add --transport stdio --scope user sso-auditor -- node "$PWD/packages/mcp/dist/stdio.js"
```

The plugin can't run from source (its config starts `npx`), so before publish use this instead of Option A.

## Which files it can read

Claude Code answers the server's MCP roots request with the folder you started `claude` in, plus any folders added with `--add-dir`, `/add-dir` or the `additionalDirectories` setting. The server reads only inside those folders, and only by absolute path. To audit a file elsewhere, start Claude Code in its folder or run `/add-dir <folder>` first. Details: [docs/privacy.md](../privacy.md#path-rules).

## Verify

1. Run `claude mcp list`; `sso-auditor` should show `✔ Connected` (or check `/mcp` inside a session: the server's row has a checkmark).
2. Start `claude` in the cloned `sso-auditor-agent` folder (so the fixtures are inside the shared folder) and ask:

   > Use the sso-auditor tools to audit fixtures/okta/saml-response-audience-mismatch.xml against fixtures/okta/sp-metadata.xml. Load them by absolute path.

3. You should see calls to `load_artifact` (with absolute paths under your clone), then `parse_saml_response`, `parse_sp_metadata` and `compare_metadata`, and an answer naming an **audience mismatch**: the assertion's audience is `https://app.example.com/` (trailing slash) but the SP entity ID is `https://app.example.com`. The NameID appears masked as `s***@example.org`. With the plugin installed, the tools are named `mcp__plugin_sso-auditor_sso-auditor__<tool>`.

A quick check without files: ask "What does AADSTS50105 mean? Use sso-auditor." You should see `triage_error` or `lookup_error_code` and an answer that the user is not assigned to the application in Entra ID.

## Troubleshooting

- **`Failed to connect`:** run the command by hand (`npx -y @sso-auditor/mcp`, or `node /abs/path/packages/mcp/dist/stdio.js`); it should wait silently for input (press Ctrl+C). Before publish, `npx` fails with a 404 from npm: use From source.
- **Slow first start with `npx`:** raise the startup timeout, for example `MCP_TIMEOUT=10000 claude`.
- **"the client shared no folders (MCP roots)" or "outside the folders the client shared":** the file is outside the folder Claude Code was started in; use `/add-dir`.
- **"only absolute paths are accepted":** ask Claude to use the full path.
- **"Unknown artifact_id":** the server restarted; load the file again by path.

## Sources

- Claude Code MCP: https://code.claude.com/docs/en/mcp (scopes, `claude mcp add` syntax and `-e` ordering, `claude mcp list`, `/mcp`, roots, `MCP_TIMEOUT`)
- Install and manage plugins: https://code.claude.com/docs/en/discover-plugins (`/plugin marketplace add`, `/plugin install name@marketplace`, `--marketplace`, `claude plugin install`)
- Create a marketplace: https://code.claude.com/docs/en/plugin-marketplaces
- Plugin components (bundled MCP servers, `plugin:<plugin>:<server>` naming): https://code.claude.com/docs/en/plugins/components
