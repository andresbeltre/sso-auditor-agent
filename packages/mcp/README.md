# @sso-auditor/mcp

`sso-auditor-mcp`: a local [MCP](https://modelcontextprotocol.io) server that gives your AI app the SSO diagnosis tools from [`@sso-auditor/core`](https://github.com/andresbeltre/sso-auditor-agent/blob/main/packages/core/README.md). Your app's model does the reasoning, on your existing subscription; the server reads files, runs the checks and masks the results on your machine. It speaks stdio and makes no network calls.

## Install

Requires Node.js 20 or later.

After the package is published, every app runs the same command:

```
npx -y @sso-auditor/mcp
```

The config for a stdio server in most apps (`mcpServers` shape):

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

Exact steps per app, each with a verification step:

| App | Page | Status |
|---|---|---|
| Claude Code (also as a plugin) | [docs/install/claude-code.md](https://github.com/andresbeltre/sso-auditor-agent/blob/main/docs/install/claude-code.md) | Tested: pending maintainer verification |
| Claude Desktop | [docs/install/claude-desktop.md](https://github.com/andresbeltre/sso-auditor-agent/blob/main/docs/install/claude-desktop.md) | Tested: pending maintainer verification |
| OpenAI Codex (CLI, IDE extension, app) | [docs/install/codex.md](https://github.com/andresbeltre/sso-auditor-agent/blob/main/docs/install/codex.md) | Untested, written from the official docs |
| Gemini CLI / Antigravity CLI | [docs/install/gemini-cli.md](https://github.com/andresbeltre/sso-auditor-agent/blob/main/docs/install/gemini-cli.md) | Untested, written from the official docs |
| Cursor | [docs/install/cursor.md](https://github.com/andresbeltre/sso-auditor-agent/blob/main/docs/install/cursor.md) | Untested, written from the official docs |
| VS Code + GitHub Copilot | [docs/install/vscode-copilot.md](https://github.com/andresbeltre/sso-auditor-agent/blob/main/docs/install/vscode-copilot.md) | Untested, written from the official docs |

### From source

```bash
git clone https://github.com/andresbeltre/sso-auditor-agent.git
cd sso-auditor-agent
npm install
npm run build
```

Then point your app at Node and the built entry point, using absolute paths:

```json
{
  "mcpServers": {
    "sso-auditor": {
      "command": "node",
      "args": ["/absolute/path/to/sso-auditor-agent/packages/mcp/dist/stdio.js"]
    }
  }
}
```

Run `npm run build` again after pulling changes. To check that the server starts and answers without any app, run this from the repo root:

```bash
npm run check:mcp
```

It builds, starts `node packages/mcp/dist/stdio.js`, completes the MCP handshake, lists the tools, calls one, and prints `MCP ROUNDTRIP OK (<n> tools)`. It exits non-zero on failure.

## Configure

The server takes no command-line options. It reads two environment variables, which you set in your app's server config (`env`):

| Variable | Default | Meaning |
|---|---|---|
| `SSO_AUDITOR_MASK` | masking on | `off`, `false`, `0` or `no` (any case) turns off people-masking for every tool result. Cookies, tokens, passwords and signature values are still removed. Read the warning in [docs/privacy.md](https://github.com/andresbeltre/sso-auditor-agent/blob/main/docs/privacy.md#mcp-server-masking-off) first. |
| `SSO_AUDITOR_ALLOWED_DIRS` | unset | Only read files inside these absolute directories, separated by `:` (macOS/Linux) or `;` (Windows). If any entry is not absolute, every read is refused. |

**File access.** Tools accept only absolute paths. If your app supports MCP roots, the server reads only inside the folders the app shares, and refuses every read until the app has sent that list (an app that supports roots but shares no folders gets every read refused); if the app does not support roots, any absolute path can be read (narrow it with `SSO_AUDITOR_ALLOWED_DIRS`). Files are limited to 10 MB, HAR files read by `extract_from_har` to 100 MB. Details: [Path rules](https://github.com/andresbeltre/sso-auditor-agent/blob/main/docs/privacy.md#path-rules).

## What it provides

- **Tools:** every tool in `@sso-auditor/core`'s `TOOL_DEFINITIONS`, with the same names, descriptions and JSON Schemas. Tools added to core appear without changes here. Today these are: `load_artifact`, `extract_from_har`, `decode_saml_assertion`, `parse_saml_response`, `validate_saml_conditions`, `parse_idp_metadata`, `parse_sp_metadata`, `compare_metadata`, `check_identity_values`, `decode_jwt`, `validate_oidc_claims`, `lookup_error_code`, `triage_error`, `collect_evidence_instructions`, `generate_diagnosis_report`, `plan_integration`, `verify_integration`. See [`@sso-auditor/core`](https://github.com/andresbeltre/sso-auditor-agent/blob/main/packages/core/README.md#tools) for what each does.
- **Instructions:** core's audit method (`AUDIT_METHOD`) followed by its setup method (`SETUP_METHOD`) is sent as the server's `instructions`, so apps that use them know both workflows: triage from a screenshot first, ask for one piece of evidence at a time, load files by path; and for a new integration, plan, resolve preflight errors, hand off, verify before and after the first sign-in.
- **Prompts** (for apps that show MCP prompts, often as slash commands):

| Prompt | Arguments | What it does |
|---|---|---|
| `triage_screenshot` | `details` (optional) | Read an SSO error screenshot, find the likely cause and which side fixes it, give fix steps. |
| `audit_files` | `paths` (required: absolute paths, comma- or newline-separated), `context` (optional) | Load the files by path and audit them. |
| `next_evidence` | `situation` (optional), `idp` (optional) | Name the single most useful next artifact to collect and how to capture it. |
| `plan_integration` | `idp` (required), `protocol` (required), `app` (optional) | Plan a new integration: collect the app's values, write the IdP steps, list the handoff values. |
| `verify_integration` | `protocol` (required), `paths` (required), `context` (optional) | Check an integration from its metadata, discovery document, SAML response or ID token. |

Tool results are one text block holding the result as JSON. A failed call (bad input, unknown tool, file refused) is returned as a tool result with `isError: true` and the error text, never as a protocol error.

**Sessions.** One server process holds one session: the artifact store and the masking salt. `artifact_id` values work until the app restarts the server; after that, the tool error tells the AI to load the file again by path.

## What leaves your machine

The server itself sends nothing anywhere. Its tool results go to your AI app, which sends them to its model provider along with the rest of the conversation. With files given by path, the provider sees artifact ids, detected types, the paths you gave, and masked results, not the raw content. Anything pasted into the chat, and every screenshot, has already been sent by the app. Full details: [docs/privacy.md](https://github.com/andresbeltre/sso-auditor-agent/blob/main/docs/privacy.md).

## Use as a library

```ts
import { createServer } from "@sso-auditor/mcp";
import { createSession } from "@sso-auditor/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

const server = createServer({ session: createSession() }); // session is optional
await server.connect(new StdioServerTransport());
```

Exports: `createServer(options?: { session?: AuditSession })`, `SERVER_NAME` (`"sso-auditor"`), `VERSION`, `toMcpTool`, `toCallToolResult`, `PROMPTS`, `renderPrompt`, `listClientRoots`. `server.ts` imports no transport, so another transport (for example Streamable HTTP) can be added in its own entry file.

## Dependencies

`@sso-auditor/core` and `@modelcontextprotocol/sdk` ^1.32 (both MIT).

## License

MIT. See [LICENSE](https://github.com/andresbeltre/sso-auditor-agent/blob/main/LICENSE).
