# Phase 6: CLI Privacy Rework Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The CLI stops pasting artifact content into the prompt: files, HAR captures and `--text` input go into one local `AuditSession`, Claude sees only artifact ids, detected types and masked summaries, `--image` sends a screenshot, and the final terminal report is unmasked locally. Carried items: allow-list fallback resend (Phase 1) and MCP roots wiring with one lifetime session (Phase 2).

**Architecture:** A new `packages/cli/src/agent/inputs.ts` does all local work before the first request (`prepareInputs` → `PreparedInput`) and renders the first user message (`buildUserContent`). `runAgent` takes the prepared input and runs every tool with `executeTool(name, input, { session })`. The commander action moves to `packages/cli/src/cli.ts` (`runAudit`) so tests can drive the whole CLI with a fake client; `index.ts` only wires commander. The MCP `createServer` owns one session and keeps its allowed roots in step with the client.

**Tech Stack:** TypeScript (ESM, NodeNext), `@anthropic-ai/sdk` ^1.8 (beta messages stream), `@modelcontextprotocol/sdk` ^1.32, commander 13, vitest 3.

**Spec:** `docs/superpowers/specs/2026-11-15-multi-client-sso-auditor-design.md` ("Packages" → `@sso-auditor/cli`, "Masking", "Constraints"). Roadmap row 6 in `docs/superpowers/plans/2026-11-15-roadmap.md`.

## Global Constraints

- CLI request settings unchanged: model `process.env.ANTHROPIC_MODEL ?? "claude-opus-5-5"`; `ANTHROPIC_EFFORT` default `medium` (invalid → one warning); `max_tokens: 64000`; `thinking: { type: "adaptive", display: "summarized" }`; `betas: ["server-side-fallback-2026-07-01"]`; `fallbacks: "default"`; tools with `eager_input_streaming: true`; refusal report; cut-off (`max_tokens`, `model_context_window_exceeded`) handling; one retry on tool-JSON parse error; `system: AUDIT_METHOD`.
- "Claude receives only artifact ids, detected types and masked summaries, then calls tools on the ids."
- "The CLI's final report, printed only in the user's own terminal, shows real values (unmasking locally from the store)."
- "Opt-out: `--no-mask` (CLI)". "Screenshots: not masked. The ... CLI warn[s] the user and suggest[s] cropping to the error box."
- "In the CLI, `--image` sends the image to Claude as a vision input and the agent calls `triage_error`."
- "Where the host supports MCP roots, reads are limited to those roots." `setAllowedRoots([])` = zero roots (refuse all), `null` = host does not use roots.
- No tool logic in front ends; `cli → core`, `mcp → core` only. Tests never touch the network.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Rulings (spec is the authority)

1. **CLI masking flag only.** The CLI passes `mask: options.mask` explicitly to `createSession`, so `SSO_AUDITOR_MASK` (the MCP server's option) does not turn CLI masking off; `--no-mask` is the CLI's opt-out. `--no-mask` prints a stderr warning.
2. **No paths or file names reach Claude.** Local paths can contain user names. `path` is removed from `load_artifact` / `extract_from_har` data before it goes into the message; artifacts are labelled by role (`main artifact`, `IdP metadata`, `SP metadata`, `HAR capture`).
3. **Summaries:** files use `executeTool("load_artifact", { path }, { session })` (core's summary + safety-net masking). `--text` uses `session.addArtifact(text, { origin: "pasted" })` and core's `summarizeArtifact` (newly exported from core) passed through `session.masker.deep`. For `error_code` / `unknown` artifacts the summary also carries `errorCodes: extractErrorCodes(content)` (error codes are a kept class), so the agent can call `lookup_error_code` / `triage_error`.
4. **Fatal vs warning:** `-i`, `--har`, `--image` failures exit 1; `--idp-metadata` / `--sp-metadata` failures warn and continue (as today). `-i` wins over `--text` (as today). At least one of `-i`, `--text`, `--har`, `--image` is required.
5. **Image limits:** media type from magic bytes (png, jpeg, gif, webp); anything else refused. Size: the base64 payload must be ≤ 5 MB (API per-image limit), i.e. file ≤ 3,932,160 bytes. Image block goes before the text block.
6. **Fallback allow-list:** before the final `fallback` block keep only `text`, earlier `fallback` blocks, and server-tool pairs (`server_tool_use` whose `id` matches the `tool_use_id` of a `*_tool_result` block before the boundary, and that result block). Everything else (thinking, redacted_thinking, tool_use, unpaired server blocks, `mcp_tool_use`/`mcp_tool_result`, unknown types) is dropped. After the boundary: unchanged.
7. **Local pre-run steps** (`load_artifact`, `extract_from_har`) are not recorded in `state.toolCalls`; "Tools used" lists the model's calls.
8. **MCP roots:** listRoots failure keeps `[]` (fail closed) and logs one stderr line; responses are sequenced so the latest request wins. Roots start on `initialized`, or on the first tool call / `list_changed` if a client skips that notification.
9. **(Fix wave)** `--issuer` / `--audience` are sent as given: the spec keeps issuer/audience values, and masking them would break `validate_oidc_claims` comparisons against raw claims.
10. **(Fix wave)** The CLI honours `SSO_AUDITOR_ALLOWED_DIRS` (spec "Path rules": it "restricts further"); only `SSO_AUDITOR_MASK` is ignored by the CLI.
11. **(Fix wave)** `-i` files that start with `{"log":` take the HAR route (100 MB limit) even without a `.har` extension; `-i` with `--text` warns that `--text` is ignored; under `--json` the banner and progress lines are suppressed so stdout is pure JSON.

## Review Focus

- `--text` holding a personal value (e.g. an email inside an error message): must not reach the request; test `--text with an email is not sent raw`.
- Relative `-i` path from the user's cwd: must load (path.resolve); test `resolves relative paths`.
- A `-i` HAR file: core refuses HAR in parse tools; the CLI should route it to `extract_from_har`; test `-i pointing at a HAR is extracted`.
- `--image` with a renamed file (e.g. `.png` that is text): refused with a clear error, nothing sent; test `refuses a non-image`.
- MCP client whose `roots/list` never answers: reads refused, not open; test `refuses reads until roots arrive`.

---

### Task 1: Fallback resend allow-list

**Files:**
- Modify: `packages/cli/src/agent/fallback.ts`
- Test: `packages/cli/tests/fallback.test.ts`

**Interfaces:** Produces `contentForResend(content: BetaContentBlock[]): BetaContentBlock[]` (same signature; same array returned when there is no `fallback` block).

- [ ] **Step 1: Write failing tests**
  - `drops unknown block types before the boundary`: `[text "a", {type:"future_internal_block", data:"x"}, fb(0), {type:"future_internal_block"}]` → `[text, fb(0), future-after]`.
  - `keeps server_tool_use only with a real *_tool_result of the same id before the boundary`: `server_tool_use srv1` + `{type:"web_search_tool_result", tool_use_id:"srv1"}` kept; `server_tool_use srv2` with a `{type:"text", tool_use_id:"srv2"}` decoy (not a result) dropped; `server_tool_use srv3` whose result is after the boundary dropped (result after boundary kept); orphan `{type:"web_fetch_tool_result", tool_use_id:"nope"}` dropped; `mcp_tool_use`/`mcp_tool_result` pair dropped.
  - Existing tests keep passing (earlier `fallback` blocks kept).
- [ ] **Step 2: Run `npx vitest run packages/cli/tests/fallback.test.ts`** — new tests FAIL.
- [ ] **Step 3: Implement** the allow-list (ruling 6); result blocks are `type.endsWith("_tool_result")` with a string `tool_use_id`.
- [ ] **Step 4: Run tests** — PASS.
- [ ] **Step 5: Commit** `fix(cli): allow-list blocks resent after a mid-output fallback`.

### Task 2: MCP server lifetime session and roots

**Files:**
- Modify: `packages/mcp/src/server.ts`, `packages/mcp/src/roots.ts` (drop the "nothing calls it yet" note)
- Test: `packages/mcp/tests/session-roots.test.ts`

**Interfaces:** Produces `createServer(options?: { session?: AuditSession }): Server` (default `createSession()`); every `CallTool` runs `executeTool(name, args, { session })`.

- [ ] **Step 1: Write failing tests** (InMemoryTransport, temp dirs `a/` and `b/` each holding a copy of `fixtures/saml-response-valid.xml`):
  - `uses one session for the server lifetime`: `load_artifact` then `parse_saml_response` with that `artifact_id` succeeds; the same id on a second server → error containing `Unknown artifact_id`.
  - `without roots support, any absolute path loads` (roots stay `null`).
  - `limits reads to the client's roots`: roots `[a]` → load `a/x.xml` ok, `b/x.xml` error contains `outside the folders`.
  - `follows roots/list_changed`: switch handler to `[b]`, `client.sendRootsListChanged()`, poll until `b/x.xml` loads and `a/x.xml` is refused.
  - `refuses reads until roots arrive`: roots handler never resolves → load error contains `shared no folders`.
- [ ] **Step 2: Run `npx vitest run packages/mcp/tests/session-roots.test.ts`** — FAIL.
- [ ] **Step 3: Implement:** `server.oninitialized` → if `getClientCapabilities()?.roots`: `session.setAllowedRoots([])` synchronously, then `refreshRoots()`; register `RootsListChangedNotificationSchema` → `refreshRoots()`. `refreshRoots` uses `listClientRoots`, a sequence counter (ruling 8), and on error keeps the current roots and writes one stderr line.
- [ ] **Step 4: Run all mcp tests** — PASS.
- [ ] **Step 5: Commit** `feat(mcp): one session per server; limit reads to client roots`.

### Task 3: CLI local inputs and first message

**Files:**
- Create: `packages/cli/src/agent/inputs.ts`
- Modify: `packages/cli/src/agent/types.ts`, `packages/cli/src/agent/agent.ts`, `packages/core/src/index.ts` (export `summarizeArtifact`)
- Test: `packages/cli/tests/inputs.test.ts`, `packages/cli/tests/agent.test.ts` (migrate to new input)

**Interfaces:**
- `export interface InputOptions { input?: string; text?: string; idpMetadata?: string; spMetadata?: string; har?: string; image?: string; issuer?: string; audience?: string }`
- `export interface PreparedArtifact { id: string; type: InputType; role: "main" | "idp_metadata" | "sp_metadata"; origin: "file" | "pasted"; summary: unknown }`
- `export interface PreparedImage { mediaType: "image/png" | "image/jpeg" | "image/gif" | "image/webp"; data: string /* base64 */; bytes: number }`
- `export interface PreparedInput { session: AuditSession; artifacts: PreparedArtifact[]; har?: unknown /* masked extract_from_har data, path removed */; image?: PreparedImage; expectedIssuer?: string; expectedAudience?: string; warnings: string[] }`
- `export class InputError extends Error {}` (fatal, message safe to print)
- `export async function prepareInputs(session: AuditSession, opts: InputOptions): Promise<PreparedInput>`
- `export function readImage(file: string): PreparedImage` (throws `InputError`); `export const MAX_IMAGE_BYTES = 3_932_160`
- `export function buildUserContent(p: PreparedInput): BetaContentBlockParam[]` — `[image?, text]`.
- `AgentInput` becomes `PreparedInput`; `runAgent(input: PreparedInput, callbacks?, client?)`.

- [ ] **Step 1: Write failing tests** in `inputs.test.ts` (session `createSession({ mask: true, allowedRoots: null, env: {} })`; personal fixture `packages/core/tests/fixtures/privacy/saml-response-personal.xml`; SECRETS `Jane.Doe`, `jane.doe`, `Doeberg`, `Finance-Admins`, `203.0.113.42`, `SIGVALUEzzz123`, `<saml:Assertion`):
  - `loads -i into the store and sends id + masked summary only`: content text contains the artifact id and `saml_response_xml`; contains no SECRET; `session.getArtifact(id).content` equals the file.
  - `resolves relative paths` (relative to `process.cwd()`).
  - `--text is stored, not sent raw`: `text: "AADSTS50105: user Jane.Doe@contoso.com"` → message has the id, `AADSTS50105`, no `Jane.Doe`, and mentions `--text`.
  - `--har runs extract_from_har locally`: `fixtures/har/saml-post.har` → message contains the derived `art_` ids, no HAR_PERSONAL value (`Patrizia`, `Exampleton`, `HAR-Finance-Team`), no fixtures path.
  - `-i pointing at a HAR is extracted` (same assertions as --har).
  - `metadata failures warn, main input failure throws InputError`.
  - `readImage`: png/jpeg/gif/webp magic bytes → mediaType; text file → `InputError` `not a PNG, JPEG, GIF or WebP`; file larger than `MAX_IMAGE_BYTES` → `InputError` mentioning `5 MB`.
  - `buildUserContent` with an image → first block `{ type: "image", source: { type: "base64", media_type, data } }`, text tells the agent to call `triage_error`.
  - `--no-mask`: session `mask: false` → summary contains `Jane.Doe@Contoso.com`, still no `<saml:Assertion`.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement** `inputs.ts` per rulings 2–5; export `summarizeArtifact` from core; update `runAgent` to build its first message with `buildUserContent` and call `executeTool(block.name, block.input, { session: input.session })`; migrate `agent.test.ts` helpers to `PreparedInput` (helper `prep(text)` using `prepareInputs`), keeping every request-settings assertion.
- [ ] **Step 4: Run cli tests** — PASS.
- [ ] **Step 5: Commit** `feat(cli): load artifacts locally and send only ids and masked summaries`.

### Task 4: CLI entry, flags, unmasked report, end-to-end privacy test

**Files:**
- Create: `packages/cli/src/cli.ts`
- Modify: `packages/cli/src/index.ts`, `package.json` (no change expected)
- Test: `packages/cli/tests/cli.test.ts`

**Interfaces:**
- `export interface AuditOptions extends InputOptions { json?: boolean; mask: boolean }`
- `export interface AuditIO { client?: AgentClient; out: (s: string) => void; err: (s: string) => void; progress?: AgentCallbacks }`
- `export async function runAudit(opts: AuditOptions, io: AuditIO): Promise<number>` — exit code; creates `createSession({ mask: opts.mask })`; prints warnings (`--no-mask`, `--image`, input warnings) via `io.err`; on success prints `formatReport(session.unmaskDeep(report), iterations)` or `formatJson(session.unmaskDeep(report))`.
- `export const IMAGE_WARNING`, `export const NO_MASK_WARNING` (exact copy below).
- New flags: `--har <file>`, `--image <file>`, `--no-mask`. Help texts updated for `-i`/`--text`.

Copy:
- `IMAGE_WARNING = "Warning: screenshots are not masked. The image is sent to Anthropic as-is; crop it to the error box so names, emails and tenant details stay out."`
- `NO_MASK_WARNING = "Warning: masking is off (--no-mask). Names, emails, user IDs, groups and IP addresses in tool results are sent to Anthropic unmasked."`

- [ ] **Step 1: Write failing tests** in `cli.test.ts` (fake client records deep-copied params; scan `JSON.stringify(allParams)`):
  - `no raw fixture content or personal values in any request`: `-i` personal fixture + `--idp-metadata fixtures/idp-metadata.xml` + `--sp-metadata fixtures/sp-metadata.xml`; fake replies call `parse_saml_response {artifact_id}` (id read from the first request) then `generate_diagnosis_report` whose summary echoes the masked NameID taken from the tool_result; assert no SECRET and no raw file text in any request; tool_use used artifact ids.
  - `terminal report is unmasked`: `out` contains `Jane.Doe@Contoso.com` (the real value), while the requests did not; same with `--json`.
  - `--no-mask`: warning on `err`; requests contain the real NameID; still no raw XML.
  - `--image`: warning `IMAGE_WARNING` on `err`; first request's first content block is an image block with the right media type; works with no other input.
  - `--har`: request contains derived ids; HAR personal values absent.
  - `missing input → exit 1` and `-i missing file → exit 1, nothing sent`.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement** `cli.ts`; reduce `index.ts` to commander wiring + API-key check + Anthropic error mapping (move the mapping into `runAudit` catch so behaviour is unchanged) + `process.exit(await runAudit(...))`.
- [ ] **Step 4: Run `npm run build && npm test && bash scripts/check-pack.sh`** — all pass; `node packages/cli/dist/index.js audit --help` lists `--har`, `--image`, `--no-mask`.
- [ ] **Step 5: Commit** `feat(cli): --image, --har, --no-mask; unmask the report locally`.
