# Phase 5: HAR Extraction Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an `extract_from_har` tool to `@sso-auditor/core` that parses a HAR file locally and returns only the SSO-relevant parts as session artifact ids with masked summaries.

**Architecture:** A pure extractor (`packages/core/src/har/extract.ts`) walks `log.entries` and yields candidate SSO items with raw values (local only). The tool module (`packages/core/src/tools/har-tool.ts`) reads the HAR through the session's path rules, stores each item as a `derived` artifact, and returns ids, types, timestamps, masked URLs and masked summaries. The raw HAR text is never stored and never echoed.

**Tech Stack:** TypeScript (strict, ESM), Node `zlib.inflateRawSync`, `fast-xml-parser` (already a dependency), vitest.

**Spec:** `docs/superpowers/specs/2026-11-15-multi-client-sso-auditor-design.md` ("Tools (in core)" → `extract_from_har`; "Masking"; "Anti-goals").

## Global Constraints

- Core has no network access and no AI calls.
- HAR contents other than the SSO parts never leave the extraction step.
- Always removed: cookies, session tokens, `Authorization` headers, passwords. JWT signatures are not returned.
- Masked: names, email local parts, user IDs; kept: domains, entity IDs, ACS/SSO URLs, tenant IDs, client IDs, issuer/audience, timestamps, error codes.
- Path rules: absolute paths only, MCP roots, `SSO_AUDITOR_ALLOWED_DIRS`; errors never echo file content.
- No changes to `packages/cli` or `packages/mcp` source.

## Rulings

1. **Size limit.** Browser HAR exports routinely exceed 10 MB (response bodies of scripts, images). HAR files read by `extract_from_har` via `path` use `MAX_HAR_BYTES = 100 MB`; everything else keeps 10 MB. The HAR is parsed in memory (`JSON.parse`); 100 MB is well within Node's string limits. `artifact_id` input (a HAR loaded with `load_artifact`) stays under the 10 MB store limit.
2. **The raw HAR is not stored** when read via `path`; only extracted items are stored (`origin: "derived"`, `derivedFrom` = HAR artifact id when given).
3. **What is stored as an artifact:** SAMLResponse (decoded XML), SAMLRequest (decoded/inflated XML), JWT-shaped `id_token`/`access_token`, OAuth `error` codes (type `error_code`). **Not stored:** authorization `code`, opaque access tokens, refresh tokens, `code_verifier`, `client_secret` (credentials no tool consumes); their presence is reported only.
4. **Token endpoint response bodies** (JSON response to a request whose body has `grant_type`) are parsed locally for `id_token`, `access_token`, `error`, `error_description`; the body itself is never returned. This is the common SPA/PKCE case.
5. **IdP error pages:** entries whose URL `detectIdp` recognises and whose status is ≥ 400, or whose text response body contains catalog error codes (`extractErrorCodes`). Only URL, status and the matched codes are returned.
6. **Masked URL:** scheme, host and path kept (then `masker.text`); query and fragment values replaced by `***` except an allowlist of structural params: `client_id`, `response_type`, `response_mode`, `scope`, `prompt`, `redirect_uri`, `error`, `SigAlg`, `wa`, `wtrealm`.
7. **Malformed JSON / not a HAR:** generic error ("not valid JSON" / "no log.entries array"), never the parser message (V8 messages quote content).
8. **Nothing found:** `success: true`, `found: 0`, a message and `whatToCapture` steps (preserve log, start before sign-in, reproduce from the start, export with content) plus a pointer to `collect_evidence_instructions`.
9. **Dedup:** the same raw value seen twice (e.g. redirect `Location` and the next request) yields one item.
10. Output keys avoid `ALWAYS_REMOVED_KEYS` names (`id_token`, `access_token`, `sid`, ...), which `masker.deep` replaces with `[removed]`.

### Fix-wave rulings (after the whole-branch review)

11. OAuth `error_description` free text is never returned (it can name the user); only catalog codes found in it (codes, or `matchMessage` hits), `hasDescription`, and `silent: true` when the authorize request used `prompt=none`.
12. `code`, `error` and query-string tokens count only in an OAuth context: IdP host, token response, a callback named by an authorize request's `redirect_uri` in the same HAR, or OAuth-only params (`session_state`, `iss`, `token_type`, `expires_in`, `grant_type`). `ws:`/`wss:` URLs are ignored.
13. `idp_error_page`: an IdP-host document (HTML or `_resourceType: "document"`) with status ≥ 400, or any IdP-host HTML/JSON response containing catalog codes (vendor-shaped codes only below 400).
14. `maskHarUrl` also masks path segments that hold an email, a JWT, an Okta user id or a long opaque value (GUIDs kept), masks `redirect_uri` recursively, and returns `scheme:***` for non-web URLs. AuthnRequest Destination/ACS URLs go through it.
15. Budgets: 1 MB per decoded SAML message, 200 items and 50 MB of stored values per HAR (`truncated: true` beyond).
16. HAR artifacts are refused by every artifact-taking tool except `extract_from_har` (shared check in `resolveArtifactInput`); `load_artifact` summarizes them as `kind: "har"`; `decode_saml_assertion` refuses input that does not decode to XML.
17. Output field names: `path` / `source_artifact_id` (matching `load_artifact` and `decode_saml_assertion`).

## Review Focus

- HAR > 10 MB but < 100 MB: must load (test with a padded HAR).
- Malformed JSON containing a personal value: error must not contain it.
- Redirect-binding SAMLRequest that is plain base64 (not deflated) and deflated: both decode.
- Multipart body where Chrome left `params` instead of `text`: still extracted.
- Masking off (`mask: false`): cookies/bearer/password/code still absent (they are never put in output at all).

---

### Task 1: HAR file reading with a 100 MB limit

**Files:** Modify `packages/core/src/artifacts/files.ts`, `packages/core/src/session.ts`; Test `packages/core/tests/har/har-read.test.ts`

**Interfaces — Produces:** `MAX_HAR_BYTES = 100 * 1024 * 1024`; `readArtifactFile(filePath, policy, opts?: { maxBytes?: number; kind?: string })`; `AuditSession.readHarFile(filePath: string): Promise<string>` (path rules, not stored).

- [ ] Tests: 12 MB HAR file reads via `readHarFile`; `loadFile` of the same file fails with "limit is 10 MB"; relative path refused; >100 MB message mentions 100 MB (stat-only check, sparse file via `truncate`).
- [ ] Implement, run, commit.

### Task 2: Extractor and fixtures

**Files:** Create `packages/core/src/har/extract.ts`, `fixtures/har/{saml-post,saml-redirect,oidc-code-id-token,error-redirect,noise}.har`; Test `packages/core/tests/har/extract.test.ts`

**Interfaces — Produces:**
```ts
export type HarItemKind = "saml_response" | "saml_request" | "oidc_id_token" | "oauth_access_token"
  | "oauth_authorization_code" | "oauth_error" | "idp_error_page";
export type HarSource = "query" | "fragment" | "form_body" | "multipart_body" | "redirect_location" | "token_response" | "response";
export interface HarItem { kind; source; entryIndex: number; timestamp?: string; method?: string; url: string;
  status?: number; binding?: "post" | "redirect"; idp?: VendorIdp; raw?: string; jwt?: boolean;
  errorCode?: string; errorDescription?: string; codes?: string[] }
export class HarParseError extends Error {}
export function extractFromHarText(text: string): { entriesScanned: number; items: HarItem[] }
export function maskHarUrl(url: string): string
```
- [ ] Fixtures: fake person "Pat Example" / `pat.example@example.com`, SPs on `*.example.com`, IdPs on real IdP hosts with fake tenants; every fixture also carries Cookie/Set-Cookie/Authorization noise.
- [ ] Tests per fixture: kinds, bindings, sources, decoded XML starts with `<`, noise yields 0 items, malformed JSON throws `HarParseError` without content.
- [ ] Implement, run, commit.

### Task 3: `extract_from_har` tool, registry, exports, privacy

**Files:** Create `packages/core/src/tools/har-tool.ts`; Modify `registry.ts` (TOOL_MODULES), `index.ts`; Tests `packages/core/tests/har/har-tool.test.ts`, extend `privacy-leak.test.ts`.

**Interfaces — Produces:** `EXTRACT_FROM_HAR_TOOL: ToolModule`; `extractFromHar(session, { path?, artifact_id? }): Promise<ToolResult>`; exports `extractFromHarText`, `maskHarUrl`, `HarParseError`, `MAX_HAR_BYTES`, types `HarItem`, `HarItemKind`, `HarSource`.

- [ ] Tests: each fixture via `path` and via `artifact_id`; returned ids work with `parse_saml_response`, `check_identity_values`, `decode_jwt`, `lookup_error_code`; nothing-found message; malformed error; privacy leak test calls `extract_from_har` on every fixture (masking on and off) and asserts the fake cookie/bearer/password/refresh/code/secret values never appear.
- [ ] Implement, run, commit.

### Task 4: AUDIT_METHOD paragraph and skill sync

- [ ] Add a "### HAR file" section to AUDIT_METHOD; `npm run sync:skill`; `npm run build && npm test && bash scripts/check-pack.sh`; commit.
