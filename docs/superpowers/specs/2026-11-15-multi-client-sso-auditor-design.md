# SSO Auditor: multi-client packages design

Date: 2026-11-15
Status: draft, awaiting approval

## Intent

SSO Auditor diagnoses broken SSO logins (SAML, OIDC, IdP error codes) and tells the person fixing it exactly which setting to change, in which admin console. Today it is one Claude-only CLI that needs an Anthropic API key.

The goal is a public, open-source tool that technical people (IT and identity admins, SaaS support and implementation engineers, developers adding SSO) can use in the AI app they already pay for, or from the command line with an API key. Each user installs only the piece they need.

Why: most people who'd use this already have Claude, ChatGPT/Codex, Gemini, Cursor or Copilot. Requiring an API account is friction, and paying per call is a barrier for a free tool. A CLI is still the right tool for scripted and CI use.

## How it gets used (the workflow the design serves)

1. **Triage from a screenshot (most common start).** A user reports "I can't log in" with a screenshot of an error page. The tool reads the error code, correlation/request ID, timestamp and which IdP's page it is, explains the likely causes for that IdP, names which side must fix it (IdP, SP/app, or user access), and gives exact fix steps. Many cases end here (e.g. `AADSTS50105`: user not assigned to the app in Entra ID).
2. **Ask for the next evidence only when needed.** If the screenshot isn't enough, the tool says exactly what to collect next and how (e.g. "capture the login with SAML-tracer: steps…", or "export a HAR file: steps…").
3. **Deep analysis of files.** SAML responses (base64 or XML), JWTs, IdP/SP metadata and HAR files. This is what the tool does today, plus HAR support.

## Goals

- **Shared core.** One library holds every parser, check, the error catalog, masking and HAR extraction. Every front end uses the same tool definitions, so a fix or new IdP lands everywhere at once.
- **MCP server** that runs locally (stdio) and works in Claude Code, Claude Desktop, OpenAI Codex, Gemini CLI, Cursor and VS Code + GitHub Copilot. The AI app does the reasoning on the user's own subscription.
- **CLI** (today's tool) for API-key and CI use, on Claude Opus 5.5 at medium effort.
- **Claude Code plugin** that installs the MCP server plus the audit method in one step.
- **Privacy by default.** Masking on by default: hide people, keep structure (below). Files are read locally by path so raw data never reaches the AI provider.
- **HAR file support.** Extract only the SSO parts locally; drop everything else.
- **Screenshot triage** as a first-class flow, backed by a strong error catalog.
- **Accurate per-IdP fix steps** for the supported IdPs (below), each with its own test fixtures.
- **Precise documentation.** A root README that explains what each package is for and exactly how to install it in each supported app, plus a README per package.

## Non-goals (for this design)

- Hosting a remote MCP server (needed for the ChatGPT web app without a tunnel, the Gemini app, claude.ai web/mobile). The code must leave room for it (see Constraints) but we don't build or run it now.
- Masking inside screenshots (needs local OCR). We warn instead.
- Logging into IdPs or SPs to read live configuration. The tool reasons from evidence only.
- Support for non-Claude models in the CLI. The CLI stays Claude-only; other models are reached through the MCP server.
- Telemetry or usage tracking of any kind.

## Anti-goals (would make this a failure even if it works)

- Raw personal data (names, emails, group names, cookies, session tokens, passwords) reaching an AI provider when the user gave the tool a file path.
- HAR contents other than the SSO parts leaving the extraction step.
- Fix steps that point to the wrong screen or setting for an IdP. Wrong advice is worse than no advice for this audience.
- Install instructions that don't work as written in a supported app.

## Constraints

- TypeScript, Node ≥ 20, ESM, strict typing (existing stack). Keep `fast-xml-parser`, `@peculiar/x509`, `jsonwebtoken`, `zod`, `commander`, `chalk`, `vitest`.
- CLI uses `@anthropic-ai/sdk` ^1.8 with the request settings already in `src/agent/agent.ts` (streaming, adaptive thinking, `output_config.effort` from `ANTHROPIC_EFFORT`, default `medium`, server-side fallbacks, eager input streaming with local input validation). These were verified with a live run on 2026-11-14.
- MCP server uses the official MCP TypeScript SDK (`@modelcontextprotocol/sdk`), stdio transport. Keep transport setup in one small file so a Streamable HTTP entry point can be added later without touching tools.
- The CLI agent loop and the MCP server must consume the same tool registry from core; no tool logic in front ends.
- Core has no network access and no AI calls.
- License stays MIT for this repo. Note: `@anthropic-ai/sdk` 1.x is Apache 2.0, which is compatible; mention it in the CLI README's dependency notes.
- npm scope `@sso-auditor` is unclaimed (checked 2026-11-15). Andrés must create the npm organization `sso-auditor` before first publish.

## Approaches considered

1. **One package, two modes** (`sso-auditor audit` and `sso-auditor mcp`). One version, one install line. Every user downloads both modes' dependencies.
2. **Separate packages in one repo (chosen).** `@sso-auditor/core`, `@sso-auditor/mcp`, `@sso-auditor/cli` in npm workspaces. Users install only what they need; core is reusable by others. Costs: version coordination and longer install lines, which precise docs offset.
3. **Separate repos.** Most overhead, duplicated core. Dropped.

Andrés chose 2 because the audience is technical and doesn't want to install extras, provided the repo explains each piece precisely and the structure is clear.

## Design

### Repo structure

```
sso-auditor-agent/
├── README.md                    # overview, which package to pick, install per app
├── LICENSE
├── package.json                 # private workspace root (scripts: build, test, typecheck)
├── tsconfig.base.json
├── packages/
│   ├── core/                    # @sso-auditor/core
│   │   ├── README.md
│   │   ├── src/
│   │   │   ├── parsers/         # saml, metadata, jwt, detect (moved from src/parsers)
│   │   │   ├── validators/      # time, error catalog (moved from src/validators)
│   │   │   ├── catalog/         # error catalog data, one file per IdP
│   │   │   ├── masking/         # PII masking
│   │   │   ├── har/             # HAR extraction
│   │   │   ├── tools/           # tool definitions + handlers + validateToolInput
│   │   │   ├── method.ts        # the audit method text (shared by CLI prompt and MCP instructions)
│   │   │   └── index.ts         # public API
│   │   └── tests/
│   ├── mcp/                     # @sso-auditor/mcp  (bin: sso-auditor-mcp)
│   │   ├── README.md            # install snippet for every supported app
│   │   └── src/
│   │       ├── server.ts        # registers core tools, instructions, prompts
│   │       └── stdio.ts         # transport entry point (bin)
│   └── cli/                     # @sso-auditor/cli  (bin: sso-auditor)
│       ├── README.md
│       └── src/                 # agent loop (current src/agent), commander CLI, formatter
├── plugins/
│   └── claude-code/             # Claude Code plugin: runs @sso-auditor/mcp + audit skill
├── .claude-plugin/
│   └── marketplace.json         # so users can add this repo as a plugin marketplace
├── fixtures/
│   ├── <idp>/                   # per-IdP synthetic samples (entra, okta, google, adfs, ping, ...)
│   └── real/                    # gitignored, never committed
└── docs/
    ├── install/                 # one page per app: claude-code, claude-desktop, codex, gemini-cli, cursor, vscode-copilot
    ├── privacy.md               # exactly what is masked, what leaves the machine, per mode
    ├── idp-coverage.md          # supported IdPs and which error codes/checks exist for each
    └── superpowers/specs/       # design docs
```

Package dependency direction: `cli → core`, `mcp → core`. `cli` and `mcp` never depend on each other.

### Packages

- **`@sso-auditor/core`**: library only, no bin. Exports the tool registry (definitions + `executeTool` + `validateToolInput`), parsers, masking, HAR extraction, the error catalog and the audit method text.
- **`@sso-auditor/mcp`**: bin `sso-auditor-mcp`. Universal install line: `npx -y @sso-auditor/mcp`. Exposes every core tool as an MCP tool, sends the audit method as the server's `instructions`, and offers MCP prompts for the three flows (triage a screenshot, audit files, what to collect next) for apps that surface prompts.
- **`@sso-auditor/cli`**: bin `sso-auditor`. Today's CLI, moved, with one structural change: it no longer pastes artifact files into the prompt. Files given with `-i`, `--idp-metadata`, `--sp-metadata` and `--har` are loaded into the artifact store locally, and Claude receives only artifact ids, detected types and masked summaries, then calls tools on the ids. Same privacy guarantee as MCP mode. Adds `--image <file>` (screenshot sent to Claude to read; not masked, with a warning) and `--har <file>`.
- **Claude Code plugin**: config that starts `npx -y @sso-auditor/mcp`, plus a skill carrying the audit method and the triage flow. Installed via `/plugin marketplace add andresbeltre/sso-auditor-agent`.

### Tools (in core)

Keep the 10 existing tools. Add:

- **Artifact handles (how raw data stays local).** Core keeps an in-process artifact store. Raw artifacts (a file read by path, a SAML response or token pulled out of a HAR, a base64 blob decoded) are stored there and referred to by a short `artifact_id`. Tools accept either `artifact_id`, `path`, or pasted content. The AI only ever sees ids and masked results; checks always run on the raw data inside the store. Handles live for the life of the MCP server process or CLI run; nothing is written to disk. After a server restart, ids are gone and the tool tells the AI to re-load by path. Pasted content still works; the tool response then includes a short note that pasted data was already sent to the AI provider and that a path avoids this.
- **`load_artifact`**: input `path`. Reads the file, detects its type locally (`detectInputType`), stores it, and returns `artifact_id`, detected type and a masked summary.
- **Path rules.** Only absolute paths are accepted (servers started by desktop apps often run with cwd `/`). Where the host supports MCP roots, reads are limited to those roots. Optional `SSO_AUDITOR_ALLOWED_DIRS` env var restricts further. Files over 10 MB are refused. Errors never echo file content, only the path and the reason.
- **`extract_from_har`**: input a HAR path. Returns only SSO-relevant entries (SAMLRequest/SAMLResponse in POST bodies or redirect query strings, `id_token`/`access_token`/`code` in fragments, queries or bodies, OIDC error redirects, IdP error pages' URLs and status codes), masked. Drops cookies, `Authorization` headers, unrelated requests and response bodies. Returns the extracted artifacts in a form the other tools accept.
- **`triage_error`**: input the facts read from a screenshot (error code, message text, IdP if identifiable, URL/host shown, correlation/request ID, timestamp). Returns: matched catalog entry or best guess, ranked likely causes, which side fixes it, fix steps, whether this is solvable now, and if not, exactly which evidence to collect next with step-by-step capture instructions for that IdP and browser.
- **`collect_evidence_instructions`**: returns capture steps on request (SAML-tracer, browser dev tools HAR export, Entra sign-in logs, Okta System Log, ADFS event log, Google Workspace audit log).

Reading the screenshot itself: in AI apps the host model reads the image and calls `triage_error` with what it read. In the CLI, `--image` sends the image to Claude as a vision input and the agent calls `triage_error`.

### Masking (default on)

Policy: **mask people, keep structure.**

- Masked: personal names, email local parts (`j***@acme.com`), user IDs that identify a person (NameID values, `sub`, `oid`, UPN local part), group and role names (replaced by a stable short hash so "same group in both places" still reads correctly), IP addresses, phone numbers.
- Kept: domains, entity IDs, ACS/SSO/SLO URLs, tenant IDs, client IDs, issuer/audience values, certificates and their metadata, timestamps, error codes, attribute names, NameID formats.
- Always removed (never masked-and-kept): cookies, session tokens, `Authorization` headers, passwords, signature values beyond what checks need. JWT signatures are not returned.
- Masking is applied in core before any tool result is returned, so both front ends get it.
- **Checks that depend on exact values run before masking.** Core compares real values locally (NameID vs expected user, email case or whitespace differences, which attribute feeds NameID, group claim values vs SP role mapping when provided) and returns the verdict, e.g. "NameID differs from the expected user only by letter case". The AI gets the conclusion without the value.
- **Hashes are salted per session.** Group and role hashes use a random salt created when the MCP server or CLI run starts, so the same group reads the same within a session but can't be guessed back from a list of common names. The CLI's final report, printed only in the user's own terminal, shows real values (unmasking locally from the store). In MCP mode the user sees what the AI sees.
- Opt-out: `--no-mask` (CLI) and an MCP server option (env var `SSO_AUDITOR_MASK=off`). Documented in `docs/privacy.md` with a plain warning.
- Screenshots: not masked. The MCP instructions and CLI warn the user and suggest cropping to the error box.

### IdP coverage

First release, full coverage (error catalog, fix-step paths, fixtures): **Microsoft Entra ID, Okta, Google Workspace, ADFS, PingFederate/PingOne.** These cover the large majority of enterprise SSO.

Second wave, catalog and fixtures added over time: OneLogin, Auth0, JumpCloud, Keycloak.

**Verification of fix steps.** Every catalog entry and fix step is written from the vendor's official documentation and stores the source URL next to it. Andrés verifies the Okta and Entra ID entries against live tenants; those are marked "verified in a live tenant". Google Workspace, ADFS and Ping entries are marked "verified against vendor docs only" until someone with a tenant checks them (contributions welcome). The first release waits for Andrés's Okta and Entra ID check; it does not wait on the other three. `docs/idp-coverage.md` shows each IdP's verification level.

"Full coverage" per IdP means: the error codes support engineers actually see most for that IdP, menu paths for each fix, at least one synthetic SAML response and metadata pair (and a JWT for OIDC-capable IdPs) in `fixtures/<idp>/`, and tests that run the checks against them.

### Documentation

- **Root README**: what the tool does (with the screenshot-to-fix example), a "which package do I need?" table (AI app user → `mcp`, scripts/CI or API key → `cli`, building your own tool → `core`), one-line install per supported app linking to `docs/install/`, the privacy summary, IdP coverage summary, and contributing basics.
- **Each package README**: install, usage, configuration, every option and env var, what data leaves the machine in that mode.
- **`docs/install/<app>.md`**: exact config snippet and verification step ("ask it to audit `fixtures/okta/broken-response.xml`; you should see…") for each app. Andrés tests Claude Code and Claude Desktop before release; those pages are marked "tested". Codex, Gemini CLI, Cursor and VS Code + Copilot pages are written from each app's official docs and marked "untested" at the top until someone confirms them. The README's install table shows the same label.

### Testing

- Unit tests for every parser, check, catalog lookup, masking rule and HAR extraction rule, no network.
- Per-IdP fixture tests.
- Masking tests that assert specific personal values never appear in any tool output.
- MCP server test that lists tools and calls one end to end over stdio.
- CLI tests mock the Anthropic client; one manual live check before each release.

### Release

Versions move in lockstep across the three packages to keep install docs simple (all at the same version). Publish order: core, then mcp and cli.

## Calls I made (Andrés can override)

- Package and bin names: `@sso-auditor/{core,mcp,cli}`, bins `sso-auditor` and `sso-auditor-mcp`.
- First-release IdP list (Entra ID, Okta, Google Workspace, ADFS, Ping) and second wave.
- Masking details within "mask people, keep structure" (exact masked/kept lists above).
- Lockstep versioning.
- Repo stays named `sso-auditor-agent`.
- MCP prompts in addition to tools and instructions.
- First release waits for Andrés's Okta and Entra ID verification only; other IdPs and the non-Claude apps ship clearly labeled by verification level.
- Raw data stays local through an in-process artifact store with ids; the CLI uses it too instead of pasting files into the prompt.
- Value-dependent checks run before masking and return verdicts; hashes salted per session; CLI's final terminal report shows real values.
- Absolute paths only, MCP roots respected, optional allowed-dirs env var, 10 MB limit, no file content in errors.

## Left to the builder

- Workspace tooling details (npm workspaces + TypeScript project references, build order, how bins are wired).
- Exact MCP SDK API usage and the Claude Code plugin/marketplace file formats (verify against current docs).
- Internal module boundaries inside core beyond the folders above.
- Error catalog data structure and file format.
- Order of the work, as long as the existing CLI keeps working at each step.
