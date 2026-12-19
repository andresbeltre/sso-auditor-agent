# @sso-auditor/cli

`sso-auditor`: plan, verify and diagnose SSO integrations from the command line.

- `sso-auditor plan` and `sso-auditor verify` run offline with no API key: they print the IdP setup runbook for an app, and check an integration before and after its first sign-in (see [Plan and verify](#plan-and-verify)).
- `sso-auditor audit` is a diagnosis agent. You give it SAML responses, JWTs, IdP/SP metadata, an error code, a HAR capture or an error screenshot; Claude (through the Anthropic API, with your API key) calls the [`@sso-auditor/core`](https://github.com/andresbeltre/sso-auditor-agent/blob/main/packages/core/README.md) tools on them and prints a report with ranked issues and fix steps.

Use this package for scripts, CI, or when you have an Anthropic API key and no AI app. If you use an AI app (Claude Code, Claude Desktop, Codex, Gemini CLI, Cursor, VS Code + Copilot), use [`@sso-auditor/mcp`](https://github.com/andresbeltre/sso-auditor-agent/blob/main/packages/mcp/README.md) instead: the app does the reasoning on your existing subscription and no API key is needed.

## Install

Requires Node.js 20 or later and an [Anthropic API key](https://console.anthropic.com).

After the package is published:

```bash
npm install -g @sso-auditor/cli
sso-auditor --version
```

### From source

```bash
git clone https://github.com/andresbeltre/sso-auditor-agent.git
cd sso-auditor-agent
npm install
npm run build
node packages/cli/dist/index.js audit --help
```

Everywhere below, replace `sso-auditor` with `node <repo>/packages/cli/dist/index.js` when running from source.

## Configure

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `ANTHROPIC_API_KEY` | yes | none | Your API key. The CLI exits with an error if it is not set. |
| `ANTHROPIC_MODEL` | no | `claude-opus-5-5` | Model id for every request. |
| `ANTHROPIC_EFFORT` | no | `medium` | Reasoning effort: `low`, `medium`, `high`, `xhigh` or `max`. Any other value prints a warning and uses `medium`. |
| `AGENT_MAX_ITERATIONS` | no | `10` | Maximum model turns before the agent stops. |
| `SSO_AUDITOR_ALLOWED_DIRS` | no | unset | Restrict file reads (all inputs except `--image`) to these absolute directories, separated by `:` (macOS/Linux) or `;` (Windows). See [Path rules](https://github.com/andresbeltre/sso-auditor-agent/blob/main/docs/privacy.md#path-rules). |

On start the CLI loads a `.env` file from the **current directory** (with [dotenv](https://github.com/motdotla/dotenv)), and values in it **override** variables already set in your shell. The repository's [`.env.example`](https://github.com/andresbeltre/sso-auditor-agent/blob/main/.env.example) lists the variables.

`SSO_AUDITOR_MASK` (the MCP server's masking switch) is ignored by the CLI. Use `--no-mask`.

The Anthropic SDK also reads its own environment variables, such as `ANTHROPIC_BASE_URL`.

## Plan and verify

No API key, no network, no model call. Relative paths are fine. `--json` prints the result as JSON.

```bash
# What's covered
sso-auditor plan

# SAML setup from the app's SP metadata
sso-auditor plan --idp entra --protocol saml --name Payroll --sp-metadata sp-metadata.xml --name-id-format email --attribute email --attribute groups

# OIDC setup for a single-page app
sso-auditor plan --idp okta --protocol oidc --name Portal --app-type spa --redirect-uri https://portal.example.com/callback

# Before the first sign-in
sso-auditor verify --protocol saml --idp-metadata idp-metadata.xml --sp-metadata sp-metadata.xml --entity-id https://payroll.example.com --acs-url https://payroll.example.com/saml/acs

# After a test sign-in
sso-auditor verify --protocol saml --idp-metadata idp-metadata.xml --saml-response response.xml --entity-id https://payroll.example.com
sso-auditor verify --protocol oidc --discovery openid-configuration.json --id-token id-token.jwt --client-id <client id>
```

Exit codes: `plan` returns 0 when the plan is ready and 2 when values are missing or a preflight check fails; `verify` returns 2 when a check fails. Both return 1 on bad input. These commands print real values (nothing is masked, because nothing leaves the machine).

## Usage

```
sso-auditor audit [options]
```

At least one of `-i`, `--text`, `--har` or `--image` is required.

| Option | Meaning |
|---|---|
| `-i, --input <file>` | The main artifact: SAML response (XML or base64), JWT, metadata XML, or a short file with an error code. Read locally, never sent to Claude. A file ending in `.har` or starting with `{"log":` is treated as a HAR capture (like `--har`). A failure to read it stops the run. |
| `-t, --text <text>` | The main artifact as a string, for example an error code. Kept locally like a file. Ignored, with a warning, when `-i` is also given. |
| `--idp-metadata <file>` | IdP metadata XML, for cross-checks. If it can't be read, the run continues with a warning. |
| `--sp-metadata <file>` | SP metadata XML, for cross-checks. If it can't be read, the run continues with a warning. |
| `--har <file>` | A browser HAR capture. Only the sign-in parts are extracted, locally (up to 100 MB). A failure stops the run. |
| `--image <file>` | Screenshot of the error page: PNG, JPEG, GIF or WebP (checked from the file's bytes), at most 3.75 MB. **Sent to Anthropic unmasked**, with a warning on stderr. A failure stops the run. |
| `--issuer <url>` | Expected OIDC issuer. Sent to Claude as given, for it to pass to `validate_oidc_claims` (which compares it with the token's `iss`). |
| `--audience <value>` | Expected OIDC audience. Sent to Claude as given, for it to pass to `validate_oidc_claims` (which compares it with the token's `aud`). |
| `--no-mask` | Turn off people-masking for this run (prints a warning to stderr). Cookies, tokens, passwords and signature values are still removed. |
| `--json` | Print the report as JSON on stdout. The banner and progress lines are suppressed so stdout is only JSON; warnings still go to stderr. |
| `-V, --version` | Print the version (top-level: `sso-auditor -V`). |
| `-h, --help` | Help. |

Relative paths are resolved from the current directory.

### Examples

```bash
# Error code
sso-auditor audit --text AADSTS50105

# SAML response with both metadata files
sso-auditor audit -i saml-response.xml --idp-metadata idp-metadata.xml --sp-metadata sp-metadata.xml

# ID token with expected issuer and audience
sso-auditor audit -i id-token.jwt --issuer https://login.microsoftonline.com/<tenant>/v2.0 --audience <client-id>

# HAR capture of the failed sign-in
sso-auditor audit --har sign-in.har

# Screenshot of the error page (cropped to the error box)
sso-auditor audit --image error.png

# JSON for scripts
sso-auditor audit -i saml-response.xml --json > report.json
```

The repository's fixtures work as inputs, for example (from the repo root):

```bash
node packages/cli/dist/index.js audit -i fixtures/saml-response-broken.xml \
  --idp-metadata fixtures/idp-metadata.xml --sp-metadata fixtures/sp-metadata.xml
```

### Output

The text report lists the protocol, a summary, and each issue with its severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), the affected system and numbered fix steps, followed by the tools the model used and the number of iterations. `--json` prints the same report as a `DiagnosisReport` object: `summary`, `protocol` (`saml`, `oidc` or `unknown`), `issues[]` (`severity`, `title`, `detail`, `affectedSystem`, `remediation[]`), `toolCallsUsed[]`, `rawFindings`.

The report is unmasked locally before it is printed: masked tokens such as `J***@contoso.com` or `group_3f9a01c2` are replaced by the real values from this run's local session. Real values appear only in your terminal.

If the model stops without producing a report (iteration limit, or output cut off), the CLI prints a report saying so with no issues.

### Exit codes

`0` when a report was printed; `1` for a missing API key, an input error (main input, HAR or image), or an API error (authentication, empty credit balance, unknown model, rate limit, network, other API errors; each has its own message).

## What leaves your machine

Only requests to the Anthropic Messages API, made with your key. Each request contains:

- the audit method (system prompt) and the tool definitions;
- a first message with artifact **ids**, detected types and **masked summaries** of your inputs (no file paths or file names; artifacts are labelled "main artifact", "IdP metadata", "SP metadata", "HAR capture"), the HAR extraction result (masked) if any, the `--issuer` / `--audience` values, and the `--image` screenshot if given;
- the model's earlier turns and the **masked** results of the tools it called.

Raw file content stays in the CLI process's memory and is gone when it exits. Requests use adaptive thinking, the `output_config.effort` setting above, and server-side fallbacks (the `server-side-fallback-2026-07-01` beta), so a request declined by one model's safety classifier can be re-run by Anthropic on another Claude model.

The model can also call `load_artifact` or `extract_from_har` with a path of its own; the CLI reads such files locally under the same path rules and returns only masked results.

Full details per mode, including exactly what masking hides and keeps: [docs/privacy.md](https://github.com/andresbeltre/sso-auditor-agent/blob/main/docs/privacy.md).

## Dependencies

`@sso-auditor/core` (MIT), `@anthropic-ai/sdk` ^1.8 (Apache-2.0, compatible with this package's MIT license), `commander`, `chalk` (MIT), `dotenv` (BSD-2-Clause).

## License

MIT. See [LICENSE](https://github.com/andresbeltre/sso-auditor-agent/blob/main/LICENSE).
