# @sso-auditor/core

The library behind SSO Integration Agent: setup guides and the integration planner and checks, SAML, metadata and JWT parsers, the checks, the per-IdP error catalog, masking, HAR extraction, and a provider-neutral tool registry that any agent loop or MCP server can expose. [`@sso-auditor/mcp`](https://github.com/andresbeltre/sso-auditor-agent/blob/main/packages/mcp/README.md) and [`@sso-auditor/cli`](https://github.com/andresbeltre/sso-auditor-agent/blob/main/packages/cli/README.md) are thin front ends over it.

Core has no network access and makes no AI calls. Its only dependency is `fast-xml-parser`.

Use this package to build your own front end (another agent framework, a web service, a test harness). To use SSO Integration Agent directly, pick the MCP server or the CLI.

## Install

Requires Node.js 20 or later. ESM only.

After the package is published:

```bash
npm install @sso-auditor/core
```

From source:

```bash
git clone https://github.com/andresbeltre/sso-auditor-agent.git
cd sso-auditor-agent
npm install
npm run build   # emits packages/core/dist
```

## Usage

### Run tools

```ts
import { createSession, executeTool, TOOL_DEFINITIONS } from "@sso-auditor/core";

const session = createSession(); // one per user session or process

const loaded = await executeTool("load_artifact", { path: "/abs/path/saml-response.xml" }, { session });
if (!loaded.success) throw new Error(loaded.error);
const { artifact_id } = loaded.data as { artifact_id: string };

const parsed = await executeTool("parse_saml_response", { artifact_id }, { session });
console.log(parsed); // { success: true, data: { ...masked... } }
```

- `TOOL_DEFINITIONS: ToolDefinition[]` holds `{ name, description, input_schema }` with plain JSON Schema. Map it to your provider's tool format (the CLI adds Anthropic's `eager_input_streaming`; the MCP server passes it through unchanged).
- `executeTool(name, input, { session? })` validates `input` against the schema (`INVALID_INPUT: ...` errors), runs the tool on the session, and masks the result. It never throws; it returns `{ success: true, data }` or `{ success: false, error }`. Without `session` it uses a process-wide default session.
- `validateToolInput(name, input)` returns an error string or `null`. `TOOL_NAMES` lists the registered names.
- `AUDIT_METHOD` is the audit method text, used as the CLI's system prompt and the MCP server's `instructions`.

### Sessions

`createSession(options?)` returns an `AuditSession`, which owns the in-memory artifact store, the masker (with a random per-session salt) and the path policy.

| Option | Default | Meaning |
|---|---|---|
| `mask` | from `SSO_AUDITOR_MASK`, else `true` | People-masking on or off. An explicit value wins over the env var. |
| `allowedRoots` | `null` | MCP roots: `null` = no roots restriction; `[]` = refuse every read; otherwise absolute paths or `file://` URIs. Change later with `setAllowedRoots`. |
| `env` | `process.env` | Where `SSO_AUDITOR_MASK` and `SSO_AUDITOR_ALLOWED_DIRS` are read from. |

Methods: `loadFile(path)`, `readHarFile(path)` (path rules, 100 MB, not stored), `addArtifact(content, meta?)`, `getArtifact(id)`, `setAllowedRoots(roots)`, `getAllowedRoots()`, `getAllowedDirs()`, `unmask(text)`, `unmaskDeep(value)` (replace mask tokens with the real values, for output shown only to the local user), and the `maskingEnabled` getter.

Environment variables read by core: `SSO_AUDITOR_MASK` (`off`, `false`, `0`, `no`, any case, turns masking off) and `SSO_AUDITOR_ALLOWED_DIRS` (absolute directories separated by the platform's path delimiter). See [docs/privacy.md](https://github.com/andresbeltre/sso-auditor-agent/blob/main/docs/privacy.md).

## Tools

Tools that take an artifact accept exactly one of `artifact_id`, `path` (absolute) or a pasted field (`load_artifact` takes only `path`; `extract_from_har` takes `path` or `artifact_id`). Pasted input works but the result carries a `privacyNote`: the content is already in the conversation.

| Tool | Input | What it does |
|---|---|---|
| `load_artifact` | `path` | Read a local file, detect its type, store it; returns `artifact_id`, type, size, path and a masked summary. |
| `extract_from_har` | `path` or `artifact_id` | Extract only the sign-in parts of a browser HAR (SAML messages, JWTs, OAuth errors, IdP error pages); stores them and returns ids and masked summaries. |
| `decode_saml_assertion` | `base64`, `artifact_id` or `path` | Decode a base64 SAML message (HTTP-POST binding) to XML; stores the XML and returns its id plus masked XML. |
| `parse_saml_response` | `xml`, `artifact_id` or `path` | Status, issuer, NameID and format, conditions, audiences, attributes, AuthnContext, signature presence. |
| `validate_saml_conditions` | `notBefore`, `notOnOrAfter` | Clock skew and expiry. |
| `parse_idp_metadata` | `xml`, `artifact_id` or `path` | Entity ID, SSO/SLO endpoints and bindings, certificates, NameID formats. |
| `parse_sp_metadata` | `xml`, `artifact_id` or `path` | Entity ID, ACS/SLO URLs, NameID formats, required attributes, signing requirements. |
| `compare_metadata` | values from the assertion and both metadata files | Audience vs SP entity ID, issuer vs IdP entity ID, destination vs ACS URL, NameID format compatibility, signing requirements. |
| `check_identity_values` | `content`, `artifact_id` or `path`; `expectedUser`, `expectedGroups`, `groupAttribute` | Compare the real NameID/claims and groups with what the app expects, locally; returns verdicts, not values. |
| `decode_jwt` | `token`, `artifact_id` or `path` | Header and (masked) claims, expiry. No signature verification; the signature is never returned. |
| `validate_oidc_claims` | `payload`, `artifact_id` or `path`; `expectedIssuer`, `expectedAudience` | `exp`, `nbf`, `iss`, `aud` and required claims. |
| `lookup_error_code` | `code`, `idp` | Catalog entry for an error code: description, causes, remediation, source URL, verification level. |
| `triage_error` | facts read from a screenshot: `error_code`, `message_text`, `url`, `correlation_id`, `timestamp`, `idp`, `browser` | Matching entry (or best guess) with causes, fix side and fix steps, whether it is solvable now, and what evidence to collect next. |
| `collect_evidence_instructions` | `kind`, or `idp` and/or `browser` | Step-by-step capture instructions: SAML-tracer, HAR export per browser, Entra sign-in logs, Okta System Log, AD FS event log, Google Workspace audit log, Ping logs. |
| `generate_diagnosis_report` | `summary`, `protocol`, `issues` | Final structured report; agent loops use it as the end signal. |
| `plan_integration` | `idp`, `protocol`; the app's values (`app_name`, `sp_entity_id`, `acs_url`, `sign_on_url`, `name_id_format`, `attributes`, `redirect_uris`, `app_type`) or `sp_metadata_path` / `sp_metadata_artifact_id` | Setup runbook for the IdP console filled with the app's values, with menu paths, vendor field names and source pages; preflight findings; handoff values; how to verify. No arguments: the covered IdP/protocol pairs. |
| `verify_integration` | `protocol`; expected values (`sp_entity_id`, `acs_url`, `name_id_format` or `client_id`, `issuer`); files as `*_path` or `*_artifact_id`: `idp_metadata`, `sp_metadata`, `saml_response`, `discovery`, `id_token` | Pass/fail/warn checks before the first sign-in (metadata or discovery, certificate dates, both sides agree) and after it (the real response or token), who fixes each failure, and a verdict. |

## Other exports

- **Parsers:** `detectInputType`, `decodeBase64Saml`, `parseSamlXml`, `parseIdpMetadata`, `parseSpMetadata`, `decodeJwt`, `validateTimeConditions`.
- **Catalog:** `CATALOG`, `IDP_INFO`, `EVIDENCE`, `findEntries`, `extractErrorCodes`, `matchMessage`, `detectIdp`, `getEvidence`, `lookupErrorCode`, `listKnownCodes`, `toErrorCodeInfo`, `listCoverage` (the data behind [docs/idp-coverage.md](https://github.com/andresbeltre/sso-auditor-agent/blob/main/docs/idp-coverage.md)), `OFFICIAL_SOURCE_HOSTS`.
- **Triage and evidence:** `triageError`, `evidenceFor`, `harKindFor`, `TRIAGE_ERROR_TOOL`, `COLLECT_EVIDENCE_TOOL`.
- **HAR:** `extractFromHarText`, `extractFromHar`, `decodeSamlParam`, `maskHarUrl`, `summarizeAuthnRequest`, `looksLikeHar`, `HarParseError`, `EXTRACT_FROM_HAR_TOOL`, `HAR_CAPTURE_TIPS`, `HAR_DROPPED_NOTE`.
- **Privacy:** `AuditSession`, `createSession`, `getDefaultSession`, `resetDefaultSession`, `ArtifactStore`, `ArtifactLoadError`, `MAX_ARTIFACT_BYTES` (10 MB), `MAX_HAR_BYTES` (100 MB), `Masker`, `REMOVED` (`"[removed]"`), `PASTED_NOTE`, `summarizeArtifact`.
- **Types:** `ToolDefinition`, `ToolResult`, `InputType`, `DiagnosisReport`, `DiagnosisIssue`, `CatalogEntry`, `FixStep`, `CoverageReport`, `TriageFacts`, `TriageResult`, `HarItem`, and the rest listed in [`src/index.ts`](https://github.com/andresbeltre/sso-auditor-agent/blob/main/packages/core/src/index.ts).

## What leaves your machine

Nothing, from core itself: it has no network code. Whatever your front end does with tool results (send them to a model provider, log them) is up to it. Results are masked by default; raw artifact content stays in the session's memory and is never written to disk.

## License

MIT. See [LICENSE](https://github.com/andresbeltre/sso-auditor-agent/blob/main/LICENSE).
