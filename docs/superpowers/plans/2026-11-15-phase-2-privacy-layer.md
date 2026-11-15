# Phase 2: Privacy Layer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Keep raw SSO data local inside `@sso-auditor/core`: an in-process artifact store with `artifact_id` handles, a `load_artifact` tool with strict path rules, masking of every tool result (default on), value-dependent checks that run on raw data and return verdicts, and a small session API for the MCP server (Phase 3) and the CLI (Phase 6).

**Architecture:** A per-process `AuditSession` owns an `ArtifactStore`, a `Masker` (random per-session salt, reverse map for local unmasking) and the path policy (MCP roots + `SSO_AUDITOR_ALLOWED_DIRS`). `executeTool` gains an optional `{ session }` argument (default: a lazily created process-wide session) and passes a `ToolContext` to handlers. Handlers do shape-aware masking of the data they return (they know which field is a NameID); `executeTool` then runs a generic safety-net pass over every result (always-removed keys, email/IP/phone patterns, and every raw value the session has ever masked).

**Tech Stack:** TypeScript (NodeNext, ESM, strict, `exactOptionalPropertyTypes`), Node ≥ 20 built-ins only (`node:fs/promises`, `node:path`, `node:crypto`, `node:url`), vitest.

**Spec:** `docs/superpowers/specs/2026-11-15-multi-client-sso-auditor-design.md` (sections "Tools (in core)" and "Masking (default on)"). Roadmap row: Phase 2 in `docs/superpowers/plans/2026-11-15-roadmap.md`.

## Global Constraints

- All code changes inside `packages/core` (plus this plan). Exception, ruled below: one line in `scripts/check-pack.sh`.
- Core has no network access and no AI calls; no new npm dependencies.
- Existing 10 tool names unchanged and still first, in the same order, in `TOOL_DEFINITIONS`. New tools live in their own files and are registered with one line each in `packages/core/src/tools/registry.ts`.
- Pasted content keeps working for every existing tool.
- Handles live only in memory for the life of the process; nothing is written to disk.
- `load_artifact` (and the `path` input on every artifact-taking tool): absolute paths only; limited to MCP roots when set; further limited by `SSO_AUDITOR_ALLOWED_DIRS`; files over 10 MB (10 × 1024 × 1024 bytes) refused; errors name only the path and the reason, never file content.
- Masked: personal names, email local parts (`j***@acme.com`), person identifiers (NameID values, `sub`, `oid`, UPN local part), group and role names (stable salted short hash), IP addresses, phone numbers.
- Kept: domains, entity IDs, ACS/SSO/SLO URLs, tenant IDs, client IDs, issuer/audience values, certificates and their metadata, timestamps, error codes, attribute names, NameID formats.
- Always removed: cookies, session tokens, `Authorization` headers, passwords, signature values. JWT signatures are not returned.
- Opt-out: `SSO_AUDITOR_MASK=off` and the programmatic option `createSession({ mask: false })` (what the CLI's `--no-mask` will pass).
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Rulings (spec is silent or ambiguous)

1. **Always-removed stays removed when masking is off.** `mask: false` turns off people-masking only; cookies, tokens, `Authorization`, passwords and signature values are still replaced by `"[removed]"`. The spec lists them separately as "never masked-and-kept".
2. **Removed values are replaced, not deleted:** the key stays with the value `"[removed]"` so the AI knows the item existed.
3. **Token formats:** `user_<8 hex>`, `person_<8 hex>`, `group_<8 hex>`, `role_<8 hex>`, `ip_<8 hex>`, `phone_<8 hex>`, `value_<8 hex>` (HMAC-SHA256 with the session salt over `kind + "\0" + raw`, first 8 hex chars). Emails: first character of the local part + `***@` + domain (`Jane.Doe@contoso.com` → `J***@contoso.com`). Person identifiers that look like emails (UPN, email-format NameID) use the email form; others use `user_`.
4. **Unknown SAML attribute values are masked** as `value_<hash>` (attribute values are almost always about the person). Unknown keys in other results get only the generic pattern pass.
5. **Value checks live in a new tool, `check_identity_values`**, in its own file. It also accepts masked tokens the AI saw earlier and resolves them locally.
6. **Exactly one source per call:** an artifact-taking tool given more than one of `artifact_id`, `path`, pasted field returns an error. The pasted field is no longer `required` in the schema; the handler enforces "one of".
7. **Pasted note** goes in `data.privacyNote` and is added whenever content came from the pasted field, whether masking is on or off.
8. **`decode_saml_assertion`** stores the decoded XML as a derived artifact and returns its `artifact_id` plus the XML text-masked (NameID, AttributeValue, SignatureValue, patterns). With masking off it returns the raw XML as before.
9. **MCP roots:** `setAllowedRoots([])` means the host declared zero roots, so every read is refused; `null` means the host does not use roots. Roots may be absolute paths or `file://` URIs; other URIs are ignored.
10. **`SSO_AUDITOR_ALLOWED_DIRS`** is split on `path.delimiter`; empty string = unset; if any entry is not absolute, every read is refused with a reason naming the variable.
11. **Paths are compared after `realpath`** on both file and roots, so a symlink inside a root pointing outside is refused.
12. **`SSO_AUDITOR_MASK`** values `off`, `false`, `0`, `no` (case-insensitive) turn masking off; an explicit `mask` option wins over the env var.
13. **`scripts/check-pack.sh`** asserts `TOOL_DEFINITIONS.length !== 10`; adding tools is required by the spec, so that one line becomes `< 10`. This is the only edit outside `packages/core`; Phases 4 and 5 will hit the same line.
14. **Ambiguous email masks** (two raw emails with the same mask) are not unmasked or resolved; `resolve` reports `ambiguous`.

## Review Focus

- **Symlink inside an allowed root pointing outside it** → refused. Test in Task 2 (`refuses a symlink that escapes the root`).
- **Relative or `~` path, or a path from a desktop app whose cwd is `/`** → refused before any read. Test in Task 2 (`refuses relative paths`).
- **A file just over 10 MB, or a binary file** → refused without reading the content into the error. Test in Task 2 (`refuses files over 10 MB`, `refuses binary files`).
- **An `artifact_id` from before a server restart** → error that says to load the file again by absolute path. Test in Task 3 (`unknown artifact id tells the AI to reload by path`).
- **OIDs and timestamps that look like IPs/IPv6** (`urn:oid:2.5.4.42`, `10:00:00`) are not mangled. Test in Task 1 (`does not mask OIDs or timestamps`).

---

## File structure after this phase

```
packages/core/src/
  masking/patterns.ts        # email/IPv4/IPv6/phone regexes, maskEmail()
  masking/masker.ts          # Masker class, classifyAttribute(), ALWAYS_REMOVED_KEYS, REMOVED
  masking/shapes.ts          # shape-aware maskers: SAML parse, decoded JWT, claims, SAML XML text
  artifacts/store.ts         # ArtifactStore, StoredArtifact
  artifacts/files.ts         # path policy + readArtifactFile, MAX_ARTIFACT_BYTES, ArtifactLoadError
  session.ts                 # AuditSession, createSession, getDefaultSession, resetDefaultSession
  validators/value-compare.ts# compareValues(), compareIdentity()
  tools/context.ts           # ToolContext, ToolModule, resolveArtifactInput(), PASTED_NOTE
  tools/summaries.ts         # summarizeArtifact()
  tools/load-artifact.ts     # load_artifact tool module
  tools/check-identity-values.ts # check_identity_values tool module
packages/core/tests/
  masking.test.ts, artifacts.test.ts, session-tools.test.ts, identity-values.test.ts, privacy-leak.test.ts
  fixtures/privacy/saml-response-personal.xml
```

---

### Task 1: Masker (patterns, tokens, shapes)

**Files:**
- Create: `packages/core/src/masking/patterns.ts`, `packages/core/src/masking/masker.ts`, `packages/core/src/masking/shapes.ts`
- Test: `packages/core/tests/masking.test.ts`

**Interfaces:**
- Produces:
  - `patterns.ts`: `maskEmail(email: string): string`; `maskPatterns(text: string, onMatch: (kind: "email" | "ip" | "phone", raw: string) => string): string` (applies email, IPv4, IPv6, phone regexes).
  - `masker.ts`:
    - `export const REMOVED = "[removed]"`
    - `export const ALWAYS_REMOVED_KEYS: ReadonlySet<string>` (lower-case): `cookie`, `cookies`, `set-cookie`, `authorization`, `proxy-authorization`, `password`, `passwd`, `client_secret`, `access_token`, `refresh_token`, `id_token`, `session_token`, `sessionid`, `session_id`, `sid`, `signature`, `signaturevalue`, `rawtoken`.
    - `export type MaskKind = "user" | "person" | "group" | "role" | "ip" | "phone" | "value"`
    - `export type AttributeClass = "email" | "person" | "user" | "group" | "role" | "phone" | "ip" | "keep" | "value"`
    - `export function classifyAttribute(name: string): AttributeClass` — on the lower-cased last path segment of the name (after the last `/`, `:` or `.` only for URL/URN names): contains `tenantid`, `identityprovider`, `authnmethodsreferences`, `authncontext` → `keep`; `mail`/`email`/`upn` → `email`; `group`/`memberof` → `group`; `role` → `role`; `phone`/`mobile`/`telephone` → `phone`; `ipaddr`/`ipaddress` → `ip`; `givenname`, `surname`, `firstname`, `lastname`, `displayname`, `fullname`, `name`, `cn`, `sn`, `nickname`, `manager` → `person`; `nameidentifier`, `objectidentifier`, `uid`, `userid`, `employeeid`, `samaccountname`, `sub`, `oid` → `user`; else `value`. Known OIDs map too: `urn:oid:0.9.2342.19200300.100.1.3` → email, `urn:oid:2.5.4.42`/`2.5.4.4`/`2.16.840.1.113730.3.1.241`/`2.5.4.3` → person, `0.9.2342.19200300.100.1.1` → user.
    - `export class Masker { constructor(opts: { enabled: boolean; salt?: Buffer }); readonly enabled: boolean; token(kind: MaskKind, raw: string): string; email(raw: string): string; identifier(raw: string, format?: string | null): string; attributeValue(attributeName: string, raw: string): string; text(s: string): string; deep(value: unknown): unknown; unmask(text: string): string; resolve(input: string): { value: string; ambiguous: boolean } }`
      - All masking methods return `raw` unchanged when `enabled` is false; `deep` still replaces values under `ALWAYS_REMOVED_KEYS` with `REMOVED` (ruling 1).
      - Every token/email mask records `masked → raw` (for `unmask`/`resolve`) and `raw → masked` (for redaction).
      - `text(s)`: pattern masking, then replaces every recorded raw value of length ≥ 3 with its mask, longest first, only where not adjacent to `[A-Za-z0-9]`.
      - `deep(value)`: recursive over arrays/plain objects; keys whose lower-cased name is in `ALWAYS_REMOVED_KEYS` → `REMOVED`; strings → `text()`; `Date` and other primitives unchanged; object keys are never masked.
      - `identifier`: email-like raw (or format ending `emailAddress`) → `email()`; else `token("user", raw)`. Raw values are compared trimmed for hashing (so the same NameID with or without surrounding whitespace gives one token) but the untrimmed raw is also recorded for redaction.
      - `resolve(input)`: exact mask → raw (`ambiguous: true` when one email mask maps to two raws, then `value` is the input); unknown input → `{ value: input, ambiguous: false }`.
  - `shapes.ts`:
    - `maskSamlParsed(p: ParsedSamlResponse, m: Masker): ParsedSamlResponse` — per assertion: `subject.nameId` via `m.identifier(nameId, nameIdFormat)`; each attribute value via `m.attributeValue(name, v)`; `statusMessage` and `parseErrors` via `m.text`; everything else unchanged.
    - `maskClaims(claims: Record<string, unknown>, m: Masker): Record<string, unknown>` — claim rules: `sub`, `oid`, `puid`, `uid` → `token("user")`; `email`, `upn`, `preferred_username`, `unique_name`, `login_hint` → `identifier`; `name`, `given_name`, `family_name`, `nickname`, `middle_name` → `token("person")`; `groups` → `token("group")` per element; `roles`, `role` → `token("role")` per element; `ipaddr` → `token("ip")`; `phone_number` → `token("phone")`; `sid` → `REMOVED`; others unchanged (generic pass handles patterns).
    - `maskDecodedJwt(d: DecodedJwt, m: Masker): Record<string, unknown>` — header unchanged; payload via `maskClaims`; `rawToken` → `REMOVED` always; `decodeError` → only its text before the first `": "` (Node's JSON errors quote input).
    - `maskSamlXmlText(xml: string, m: Masker): string` — regex over the XML text (any namespace prefix): `SignatureValue` content → `REMOVED` (always); `NameID` content → `m.identifier` (format from the open tag); inside each `Attribute` element, every `AttributeValue` content → `m.attributeValue(Name ?? FriendlyName)`; then `m.text`.

- [ ] **Step 1: Write the failing tests** in `packages/core/tests/masking.test.ts`:
  - `masks email local parts and keeps the domain`: `new Masker({enabled:true}).email("Jane.Doe@contoso.com") === "J***@contoso.com"`.
  - `group hashes are stable within a session and differ across sessions`: same masker, `token("group","Finance-Admins")` twice equal and matches `/^group_[0-9a-f]{8}$/`; a second `Masker` gives a different token.
  - `text() masks emails, IPv4, IPv6 and +phones`: `"user bob@x.io from 203.0.113.42 / 2001:db8::1 call +1 415 555 0134"` → result contains none of `bob@`, `203.0.113.42`, `2001:db8::1`, `415 555 0134`.
  - `does not mask OIDs or timestamps`: `m.text("urn:oid:2.5.4.42 at 2026-03-07T10:00:00Z")` unchanged.
  - `redacts any raw value it has masked before`: after `m.token("person","Jane Doe")`, `m.text("Hello Jane Doe!")` does not contain `Jane Doe`.
  - `deep() replaces always-removed keys even when disabled`: `new Masker({enabled:false}).deep({ headers: { Authorization: "Bearer abc", Cookie: "s=1" }, password: "pw", keep: "x" })` equals `{ headers: { Authorization: "[removed]", Cookie: "[removed]" }, password: "[removed]", keep: "x" }`.
  - `disabled masker returns raw values`: `email("a@b.com") === "a@b.com"`.
  - `unmask and resolve round-trip`: `unmask("see " + email("Jane.Doe@contoso.com"))` contains `Jane.Doe@contoso.com`; `resolve(groupToken).value === "Finance-Admins"`; two emails `jane@x.com`, `john@x.com` → `resolve("j***@x.com").ambiguous === true`.
  - `classifyAttribute` table: `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` → email; `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups` → group; `http://schemas.microsoft.com/identity/claims/tenantid` → keep; `urn:oid:2.5.4.42` → person; `department` → value.
  - `maskSamlParsed masks NameID and attribute values but keeps names, formats and issuer` (use `parseSamlXml` on `fixtures/saml-response-broken.xml`): NameID `_3b7e4f1a2c9d8e5f6b0a4c7d2e8f1a3b` absent, `bob.builder@contoso.com` absent, `b***@contoso.com` present, attribute name and issuer present.
  - `maskDecodedJwt removes the raw token and masks claims`: JWT built in-test with `{ sub: "00u1abcd", email: "Jane.Doe@contoso.com", name: "Jane Doe", groups: ["Finance-Admins"], tid: "tenant-123", iss: "https://login.example.com" }`: output JSON lacks `00u1abcd`, `Jane`, `Finance-Admins`, the token string and its signature segment; keeps `tenant-123` and the issuer.
  - `maskSamlXmlText` on the broken fixture plus a `<ds:SignatureValue>SIGSECRET</ds:SignatureValue>` inserted: lacks the NameID, the email and `SIGSECRET`.
- [ ] **Step 2: Run** `npx vitest run packages/core/tests/masking.test.ts` — expect FAIL (modules missing).
- [ ] **Step 3: Implement** the three files to the interfaces above. IPv4 regex must reject a match preceded by `[\d.]` or `oid:` and followed by `[\d.]`; IPv6 only matches the full 8-group form or a form containing `::` with at least two hex groups; phone requires a leading `+` and 8–15 digits total.
- [ ] **Step 4: Run** the same command — expect PASS; then `npm run build` — expect no errors.
- [ ] **Step 5: Commit** `feat(core): add masker with salted tokens, patterns and shape maskers`.

### Task 2: Artifact store, path rules and session

**Files:**
- Create: `packages/core/src/artifacts/store.ts`, `packages/core/src/artifacts/files.ts`, `packages/core/src/session.ts`
- Test: `packages/core/tests/artifacts.test.ts`

**Interfaces:**
- Consumes: `Masker` (Task 1), `detectInputType`.
- Produces:
  - `store.ts`: `export type ArtifactOrigin = "file" | "pasted" | "derived"`; `export interface StoredArtifact { readonly id: string; readonly type: InputType; readonly origin: ArtifactOrigin; readonly path?: string; readonly derivedFrom?: string; readonly sizeBytes: number; readonly content: string; readonly createdAt: Date }`; `export interface AddArtifactMeta { origin?: ArtifactOrigin; path?: string; derivedFrom?: string; type?: InputType }`; `export class ArtifactStore { add(content: string, meta?: AddArtifactMeta): StoredArtifact; get(id: string): StoredArtifact | undefined; list(): StoredArtifact[]; get size(): number; clear(): void }`. Ids `art_` + 8 random hex chars (`crypto.randomBytes(4)`), unique within the store. A leading BOM is stripped; `type` defaults to `detectInputType(content)`; `origin` defaults to `"pasted"`.
  - `files.ts`: `export const MAX_ARTIFACT_BYTES = 10 * 1024 * 1024`; `export class ArtifactLoadError extends Error { readonly path: string; readonly reason: string }` with message `` `Cannot load "${path}": ${reason}` ``; `export interface PathPolicy { roots: readonly string[] | null; allowedDirs: readonly string[] | null; allowedDirsError?: string }`; `export function normalizeRoot(rootOrUri: string): string | null` (file URI → path via `fileURLToPath`, absolute path → `path.resolve`, anything else → null); `export function parseAllowedDirs(value: string | undefined): { dirs: string[] | null; error?: string }`; `export async function readArtifactFile(filePath: string, policy: PathPolicy): Promise<string>`.
    - Order of checks in `readArtifactFile`: string & non-empty & no NUL; `path.isAbsolute` ("only absolute paths are accepted"); `policy.allowedDirsError`; `realpath` (ENOENT → "file not found", EACCES → "permission denied", other → "cannot be read"); `stat.isFile()` ("not a regular file"); `size > MAX_ARTIFACT_BYTES` ("file is N.N MB; the limit is 10 MB"); roots (`[]` → "the client shared no folders (MCP roots)"; outside → "outside the folders the client shared (MCP roots)"); allowedDirs (outside → "outside SSO_AUDITOR_ALLOWED_DIRS"); read UTF-8; contains `\0` → "binary file; expected text (XML, base64 or a JWT)". Roots and dirs are realpath'd (missing ones dropped) before comparing with `path.relative`. Never put file content or `err.message` in the reason.
  - `session.ts`:
    - `export interface SessionOptions { mask?: boolean; allowedRoots?: readonly string[] | null; env?: Readonly<Record<string, string | undefined>> }`
    - `export class AuditSession { readonly store: ArtifactStore; readonly masker: Masker; get maskingEnabled(): boolean; setAllowedRoots(roots: readonly string[] | null): void; getAllowedRoots(): readonly string[] | null; getAllowedDirs(): readonly string[] | null; loadFile(filePath: string): Promise<StoredArtifact>; addArtifact(content: string, meta?: AddArtifactMeta): StoredArtifact; getArtifact(id: string): StoredArtifact | undefined; unmask(text: string): string; unmaskDeep<T>(value: T): T }` — `loadFile` reads via `readArtifactFile` and adds with `origin: "file"`, `path` = the given path; it throws `ArtifactLoadError`. `setAllowedRoots` maps entries through `normalizeRoot`, dropping nulls (an input of `[]` stays `[]`). Env (`options.env ?? process.env`) is read once at construction: `SSO_AUDITOR_MASK` (ruling 12) and `SSO_AUDITOR_ALLOWED_DIRS` (ruling 10). Salt is `randomBytes(16)` per session.
    - `export function createSession(options?: SessionOptions): AuditSession`
    - `export function getDefaultSession(): AuditSession` (lazily created once per process from `process.env`)
    - `export function resetDefaultSession(options?: SessionOptions): AuditSession` (replaces the default; for tests and for front ends that want to set options before first use)

- [ ] **Step 1: Write the failing tests** in `packages/core/tests/artifacts.test.ts` (use `fs.mkdtempSync(os.tmpdir())`, clean up in `afterEach`):
  - `store assigns short ids and detects type`: id matches `/^art_[0-9a-f]{8}$/`; adding the IdP fixture gives `type === "idp_metadata_xml"`; `get(id).content` is the content.
  - `loads an absolute path inside the roots`: `createSession({ allowedRoots: [dir] }).loadFile(join(dir,"a.xml"))` resolves with `origin === "file"`.
  - `accepts file:// roots`: `setAllowedRoots([pathToFileURL(dir).href])` then load succeeds.
  - `refuses relative paths`: `loadFile("fixtures/idp-metadata.xml")` and `loadFile("~/x.xml")` reject with `ArtifactLoadError` whose message contains `only absolute paths`.
  - `refuses paths outside the roots`: file in `dir2`, roots `[dir]` → message contains `outside the folders`.
  - `refuses everything when the client shared no roots`: `setAllowedRoots([])` → message contains `shared no folders`.
  - `refuses a symlink that escapes the root`: symlink in `dir` to a file in `dir2` → refused, `outside`.
  - `applies SSO_AUDITOR_ALLOWED_DIRS on top of roots`: `createSession({ env: { SSO_AUDITOR_ALLOWED_DIRS: dir } })` loads from `dir`, refuses `dir2` with `SSO_AUDITOR_ALLOWED_DIRS`; `env: { SSO_AUDITOR_ALLOWED_DIRS: "relative/dir" }` refuses everything with a message naming the variable.
  - `refuses files over 10 MB`: file written with the content `"SECRETCONTENT"` then `truncateSync(f, MAX_ARTIFACT_BYTES + 1)` → message contains `limit is 10 MB` and not `SECRETCONTENT`.
  - `refuses binary files` (content `"<a>\0SECRET"`) → message contains `binary` and not `SECRET`.
  - `missing file error names only the path`: message equals `` `Cannot load "${p}": file not found` ``.
  - `masking defaults on and honors SSO_AUDITOR_MASK=off and the mask option`: `createSession({ env: {} }).maskingEnabled === true`; `env: { SSO_AUDITOR_MASK: "off" }` → false; `{ mask: true, env: { SSO_AUDITOR_MASK: "off" } }` → true; `{ mask: false }` → false.
  - `getDefaultSession returns one session until reset`.
- [ ] **Step 2: Run** `npx vitest run packages/core/tests/artifacts.test.ts` — expect FAIL.
- [ ] **Step 3: Implement** the three files.
- [ ] **Step 4: Run** the test file — PASS; `npm run build` — no errors.
- [ ] **Step 5: Commit** `feat(core): add artifact store, path rules and audit session`.

### Task 3: Tool context, artifact inputs on existing tools, `load_artifact`, result masking

**Files:**
- Create: `packages/core/src/tools/context.ts`, `packages/core/src/tools/summaries.ts`, `packages/core/src/tools/load-artifact.ts`
- Modify: `packages/core/src/tools/registry.ts`, `saml-tools.ts`, `metadata-tools.ts`, `oidc-tools.ts`, `packages/core/tests/registry.test.ts`
- Test: `packages/core/tests/session-tools.test.ts`

**Interfaces:**
- Consumes: `AuditSession`, `getDefaultSession`, `ArtifactLoadError`, `StoredArtifact` (Task 2); `Masker`, shape maskers (Task 1).
- Produces:
  - `context.ts`:
    - `export interface ToolContext { session: AuditSession }`
    - `export type ToolHandler = (input: Record<string, unknown>, ctx: ToolContext) => ToolResult | Promise<ToolResult>`
    - `export interface ToolModule { definition: ToolDefinition; handler: ToolHandler }`
    - `export const PASTED_NOTE = "This content was pasted into the conversation, so it has already been sent to your AI provider. To keep raw data on this machine, call load_artifact with the file's absolute path and pass the returned artifact_id instead."`
    - `export const ARTIFACT_INPUT_PROPERTIES` — `{ artifact_id: { type: "string", description: "Id returned by load_artifact (or another tool). Raw data stays local." }, path: { type: "string", description: "Absolute path to a local file; it is read locally and never sent to the AI." } }`
    - `export type ResolvedInput = { content: string; artifact: StoredArtifact; pasted: boolean }`
    - `export async function resolveArtifactInput(input: Record<string, unknown>, ctx: ToolContext, pastedField: string): Promise<ResolvedInput | { error: string }>` — exactly one of `artifact_id` / `path` / `pastedField` must be a non-empty string (ruling 6; error text: `` `Provide exactly one of "artifact_id", "path" or "${pastedField}".` ``); unknown id → `` `Unknown artifact_id "${id}". Artifact ids only last while this server or CLI run is alive; load the file again with load_artifact using its absolute path.` ``; `path` → `ctx.session.loadFile` (ArtifactLoadError → its message); pasted → `ctx.session.addArtifact(content, { origin: "pasted" })`, `pasted: true`.
  - `summaries.ts`: `export function summarizeArtifact(a: StoredArtifact, m: Masker): Record<string, unknown>` — by type: SAML (b64 decoded first) → `{ kind, issuer, statusCode, destination, isSigned, assertions: [{ issuer, nameId (masked), nameIdFormat, audiences, notBefore, notOnOrAfter, attributeNames, isSigned }], parseErrors }`; IdP/SP metadata → `{ entityId, ssoServices | acsServices (binding + location), nameIdFormats, certificateCount, wantAuthnRequestsSigned | wantAssertionsSigned }`; JWT → `{ header: { alg, typ, kid }, iss, aud, exp, iat, nbf, isExpired, sub (masked), claimNames }`; `error_code` → `{ code: m.text(content.trim()) }`; unknown → `{ lines, note: "Type not recognised; content not shown." }`.
  - `load-artifact.ts`: `export const loadArtifactTool: ToolModule` — name `load_artifact`, input `{ path: string }` required; returns `{ artifact_id, type, path, sizeBytes, summary, hint: "Pass artifact_id to the other tools instead of pasting content." }`.
  - Registry: `executeTool(name: string, input: unknown, options?: ExecuteToolOptions): Promise<ToolResult>` with `export interface ExecuteToolOptions { session?: AuditSession }`; `const TOOL_MODULES: ToolModule[] = [ loadArtifactTool, ]` (one line per new tool); `TOOL_DEFINITIONS = [...the 10 existing, ...TOOL_MODULES.map(t => t.definition)]`; HANDLERS includes module handlers. After the handler: success → `data = session.masker.deep(data)`; failure → `error = session.masker.text(error)` (also for thrown errors).
  - Existing tools: `decode_saml_assertion` (pasted field `base64`), `parse_saml_response` (`xml`; artifact of type `saml_assertion_b64` is decoded first), `parse_idp_metadata` / `parse_sp_metadata` (`xml`), `decode_jwt` (`token`), `validate_oidc_claims` (pasted field `payload` object kept as is; also accepts `artifact_id`/`path` of a JWT, decoding the raw token and validating its payload). Each schema gets `ARTIFACT_INPUT_PROPERTIES`, its pasted field loses `required`, descriptions mention `artifact_id`/`path`. Each success result includes `artifact_id` (the stored or pasted artifact) and, when pasted, `privacyNote: PASTED_NOTE`. Outputs masked via `maskSamlParsed` / `maskDecodedJwt` / `maskClaims` (`validate_oidc_claims` masks `checkedClaims` and the `actual`/`expected` of issues via `m.text`). `decode_saml_assertion` follows ruling 8 (derived artifact with `derivedFrom`, `xml` from `maskSamlXmlText`, `hint` says to pass `artifact_id` to `parse_saml_response`).

- [ ] **Step 1: Update `registry.test.ts`**: the first 10 names stay in the existing order (`TOOL_DEFINITIONS.slice(0, 10)`), and `TOOL_NAMES` includes `load_artifact`; keep the existing `lookup_error_code` validation test.
- [ ] **Step 2: Write the failing tests** in `packages/core/tests/session-tools.test.ts` (each test uses `createSession({ allowedRoots: null, env: {} })` passed as `{ session }`):
  - `load_artifact returns an id, the type and a masked summary`: on `fixtures/saml-response-broken.xml` (absolute path) → `type === "saml_response_xml"`, `artifact_id` matches `/^art_/`, JSON lacks `bob.builder@contoso.com` and the NameID.
  - `load_artifact refuses relative paths without reading`: `{ path: "fixtures/idp-metadata.xml" }` → `success: false`, error contains `only absolute paths`.
  - `tools accept artifact_id, path or pasted content`: `parse_idp_metadata` with `{ artifact_id }`, `{ path }` and `{ xml }` all succeed with the same `entityId`; only the pasted one has `privacyNote` equal to `PASTED_NOTE`.
  - `more than one source is an error`: `{ artifact_id, xml }` → error `Provide exactly one of "artifact_id", "path" or "xml".`
  - `unknown artifact id tells the AI to reload by path`: error contains `load the file again with load_artifact`.
  - `parse_saml_response decodes a base64 artifact`: store base64 of the broken fixture via `session.addArtifact`, parse by id → `issuer` is the Okta issuer.
  - `decode_saml_assertion stores the decoded XML and masks it`: pasted base64 → `artifact_id` of a `derived` artifact whose content is the raw XML; returned `xml` lacks the email and NameID; with `createSession({ mask: false, env: {} })` the returned `xml` equals the raw XML.
  - `decode_jwt never returns the token or signature, even with masking off`.
  - `validate_oidc_claims runs on a JWT artifact`: expired JWT artifact → `valid === false` with an `exp` issue; JSON lacks the `sub` value.
  - `errors are masked`: a handler error that contains an email (e.g. `parse_saml_response` by `path` to a missing file named `/tmp/jane.doe@contoso.com.xml`) → error lacks `jane.doe@`.
  - `uses the default session when none is passed`: `executeTool("load_artifact", { path })` then `executeTool("parse_saml_response", { artifact_id })` without options succeeds.
- [ ] **Step 3: Run** `npx vitest run packages/core/tests` — expect the new tests to FAIL.
- [ ] **Step 4: Implement** context, summaries, load-artifact, the handler changes and the registry wiring.
- [ ] **Step 5: Run** `npm run build && npm test` — all PASS (CLI tests unchanged).
- [ ] **Step 6: Commit** `feat(core): artifact handles, load_artifact and masked tool results`.

### Task 4: `check_identity_values`, leak test, public API, pack check

**Files:**
- Create: `packages/core/src/validators/value-compare.ts`, `packages/core/src/tools/check-identity-values.ts`, `packages/core/tests/fixtures/privacy/saml-response-personal.xml`
- Modify: `packages/core/src/tools/registry.ts` (one line), `packages/core/src/index.ts`, `scripts/check-pack.sh` (ruling 13)
- Test: `packages/core/tests/identity-values.test.ts`, `packages/core/tests/privacy-leak.test.ts`

**Interfaces:**
- Consumes: `resolveArtifactInput`, `ToolModule`, `ARTIFACT_INPUT_PROPERTIES` (Task 3); `Masker.resolve`, `Masker.token`, `classifyAttribute` (Task 1).
- Produces:
  - `value-compare.ts`: `export type ValueMatch = "exact" | "case_only" | "whitespace_only" | "case_and_whitespace" | "different"`; `export function compareValues(expected: string, actual: string): ValueMatch` (whitespace = leading/trailing/internal whitespace differences); `export type IdentityMatch = ValueMatch | "same_local_part_different_domain" | "different_user_same_domain"`; `export function compareIdentity(expected: string, actual: string): IdentityMatch` (the two email verdicts only when both look like emails and `compareValues` says `different`).
  - `check-identity-values.ts`: `export const checkIdentityValuesTool: ToolModule`, name `check_identity_values`. Input: `artifact_id` / `path` / `content` (pasted SAML XML, base64 SAML or JWT) + optional `expectedUser: string`, `expectedGroups: string[]` (the SP's role-mapping values), `groupAttribute: string`. Both expected inputs may be raw values or masked tokens seen earlier; they are passed through `masker.resolve` (ambiguous → verdict `ambiguous_masked_input`). Output (no raw values; group references are `masker.token("group", value)`):
    - `protocol: "saml" | "oidc"`, `artifact_id`
    - SAML: `nameId: { format, hasSurroundingWhitespace, hasUppercase, matchesAttributes: { attribute: string; match: ValueMatch }[] }` — whitespace read from the raw NameID text in the XML (regex, since the parser trims); `matchesAttributes` lists attributes with a value whose `compareValues` is not `different`.
    - `expectedUser?: { comparedTo: string; match: IdentityMatch | "ambiguous_masked_input" }[]` — SAML: `"NameID"` plus each email/user-class attribute; OIDC: each present claim of `sub`, `email`, `upn`, `preferred_username`, `unique_name`.
    - `groups?: { source: string | null; expected: { group: string; match: ValueMatch | "missing" | "ambiguous_masked_input" }[]; presentCount: number; unmatchedPresentCount: number }` — source = `groupAttribute`, else the first attribute classified `group` (SAML) / claim `groups` then `roles` (OIDC); `match` is the best `compareValues` over present values, `"missing"` when all are `different`.
    - `verdicts: string[]` — plain sentences built only from attribute/claim names and verdicts, e.g. `"Expected user differs from NameID only by letter case."`, `"NameID has leading or trailing whitespace."`, `"NameID is fed by attribute 'http://…/emailaddress' (exact match)."`, `"Group group_1a2b3c4d is missing from the 'groups' attribute."`.
  - `index.ts` adds: `createSession`, `getDefaultSession`, `resetDefaultSession`, `AuditSession`, type `SessionOptions`; `ArtifactStore`, types `StoredArtifact`, `ArtifactOrigin`, `AddArtifactMeta`; `ArtifactLoadError`, `MAX_ARTIFACT_BYTES`; `Masker`, `REMOVED`, types `MaskKind`; types `ExecuteToolOptions`, `ToolContext`, `ToolModule`, `ToolHandler`; `PASTED_NOTE`.

- [ ] **Step 1: Write the fixture** `saml-response-personal.xml`: a signed-looking Response (Okta issuer) with `<ds:SignatureValue>SIGVALUEzzz123</ds:SignatureValue>`, NameID (emailAddress format) `"\n   Jane.Doe@Contoso.com  \n"`, `SubjectConfirmationData Address="203.0.113.42"`, attributes `…/claims/emailaddress` = `jane.doe@contoso.com`, `…/claims/givenname` = `Jane`, `…/claims/surname` = `Doeberg`, `…/claims/displayname` = `Jane Doeberg`, `…/claims/groups` = `Finance-Admins`, `VPN Users`, `…/identity/claims/role` = `GlobalReader`, `mobilePhone` = `+1 415 555 0134`, `…/identity/claims/tenantid` = `11111111-2222-3333-4444-555555555555`.
- [ ] **Step 2: Write the failing tests** in `identity-values.test.ts`:
  - `compareValues` table: `("a@b.com","a@b.com")` exact; `("Jane@x.com","jane@x.com")` case_only; `("jane@x.com"," jane@x.com ")` whitespace_only; `("Jane@x.com"," jane@x.com")` case_and_whitespace; `compareIdentity("jane@x.com","jane@y.com")` same_local_part_different_domain; `("jane@x.com","john@x.com")` different_user_same_domain.
  - `reports NameID case difference without revealing it`: fixture by `path`, `expectedUser: "jane.doe@contoso.com"` → `expectedUser` entry for `NameID` is `case_and_whitespace` (raw NameID has whitespace and capitals); `nameId.hasSurroundingWhitespace === true`; output JSON lacks `Jane.Doe`, `jane.doe`.
  - `finds which attribute feeds NameID`: `matchesAttributes` contains the emailaddress attribute.
  - `accepts masked tokens as expected values`: first `parse_saml_response` on the fixture, take the masked group token for `Finance-Admins` from its output, then `check_identity_values` with `expectedGroups: [thatToken, "Payroll"]` → first `present`, second `missing`; output lacks `Finance-Admins` and `Payroll`.
  - `case-only group mismatch`: `expectedGroups: ["finance-admins"]` → `case_only`.
  - `OIDC: compares expectedUser to claims`: JWT `{ sub:"00u1abcd", email:"Jane.Doe@contoso.com", groups:["Finance-Admins"] }` pasted as `content`, `expectedUser:"jane.doe@contoso.com"` → `email` entry `case_only`; `privacyNote` present.
- [ ] **Step 3: Write the failing leak test** in `privacy-leak.test.ts`: `SECRETS = ["Jane.Doe", "jane.doe", "Jane Doeberg", "Doeberg", "Finance-Admins", "VPN Users", "GlobalReader", "203.0.113.42", "415 555 0134", "SIGVALUEzzz123", "00u1abcd", "sess-cookie-value", "Bearer eyJ"]` plus the JWT string and its signature segment. With a fresh masked session, call every tool in `TOOL_NAMES` with inputs built from the fixture and the test JWT (by `path`, by `artifact_id` and pasted; `compare_metadata`, `validate_saml_conditions`, `lookup_error_code` and `generate_diagnosis_report` with inputs containing `Jane.Doe@contoso.com` in free-text fields), and `masker.deep({ headers: { Cookie: "sess-cookie-value", Authorization: "Bearer eyJabc" } })`; `JSON.stringify` of every result must contain none of the SECRETS. Also assert a test exists for every tool name (`expect(new Set(called)).toEqual(new Set(TOOL_NAMES))`) and that the tenant ID, issuer and attribute names are still present. Second case: `session.unmask(JSON.stringify(result))` of `parse_saml_response` contains `jane.doe@contoso.com` and `Finance-Admins` (local display).
- [ ] **Step 4: Run** `npx vitest run packages/core/tests` — expect FAIL.
- [ ] **Step 5: Implement** value-compare, the tool module, its one registry line and the index exports; fix any leak the test finds in the owning shape masker.
- [ ] **Step 6: Edit** `scripts/check-pack.sh`: `TOOL_DEFINITIONS.length !== 10` → `TOOL_DEFINITIONS.length < 10`.
- [ ] **Step 7: Run** `npm run build && npm test && bash scripts/check-pack.sh` — all pass, last line `PACK CHECK PASSED`.
- [ ] **Step 8: Commit** `feat(core): value checks before masking, privacy leak test and session API`.
