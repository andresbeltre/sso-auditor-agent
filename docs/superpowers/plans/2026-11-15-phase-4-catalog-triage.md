# Phase 4: Error Catalog, IdP Fixtures and Screenshot Triage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give `@sso-auditor/core` a sourced, per-IdP error catalog (Entra ID, Okta, Google Workspace, ADFS, PingFederate/PingOne, SAML 2.0 status URNs), the `triage_error` and `collect_evidence_instructions` tools for the screenshot-first flow, per-IdP synthetic fixtures with tests, and a machine-readable coverage export for Phase 7.

**Architecture:** Catalog data lives in `packages/core/src/catalog/`, one data file per IdP, all typed by `catalog/types.ts` and aggregated in `catalog/index.ts`, which also owns lookup, code extraction, message matching and IdP detection. `validators/error-codes.ts` becomes a thin compatibility adapter over the catalog so `lookupErrorCode`/`listKnownCodes` and `lookup_error_code` keep working. New tools live in their own files and are registered with one line each through a `MODULE_TOOLS` list in `registry.ts`.

**Tech Stack:** TypeScript (NodeNext, ESM, strict, `exactOptionalPropertyTypes`), npm workspaces, `tsc -b`, vitest. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-15-multi-client-sso-auditor-design.md` (roadmap row: Phase 4 in `docs/superpowers/plans/2026-11-15-roadmap.md`)

## Global Constraints

- Core has no network access and no AI calls; tests never touch the network.
- Every catalog entry and every evidence instruction "is written from the vendor's official documentation and stores the source URL next to it". `sourceUrl` must be an official vendor page (learn.microsoft.com, help.okta.com, developer.okta.com, support.google.com, developers.google.com, docs.pingidentity.com, apidocs.pingidentity.com, docs.oasis-open.org, mozilla/apple/microsoft/google browser docs) that the author actually fetched and read.
- All entries start with `verification: "vendor-docs"`; `"live-tenant"` is reserved for Andrés's later Okta/Entra checks.
- Never invent error codes, URLs or menu paths. If a menu path cannot be confirmed in the source page, set `pathConfirmed: false` and explain in `note`; do not guess.
- "Fix steps that point to the wrong screen or setting for an IdP" are an anti-goal: wrong advice is worse than none.
- Fixtures: synthetic only, fake people, `example.com` / `example.org` / `example.net` domains for people and SPs; real vendor hostnames (e.g. `login.microsoftonline.com`) may appear only where the IdP's format requires them, with fake tenant/org IDs.
- Do not move existing `fixtures/*.xml` files (existing tests read them by path).
- New tools go in their own files under `packages/core/src/tools/` and are registered with one line each in `registry.ts`.
- Out of scope (other phases): masking/artifact store, MCP server, HAR extraction, CLI changes, docs.
- Every commit message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Rulings (spec is authority; made by the planner)

1. **Legacy pseudo-codes dropped.** `invalid_audience`, `invalid_signature`, `nameid_format_mismatch` were invented keys with no vendor source; they are removed from the catalog (those conditions are detected by `compare_metadata`). The unsourced legacy Entra/Okta entries are replaced by researched entries.
2. **Message-only errors.** When an IdP shows an error with no code, the entry's `codeKind` is `"message-only"` and its `code` is a catalog key of the form `<idp>:msg:<kebab-name>` (clearly ours, not the vendor's); it is found via `messagePatterns`.
3. **Fix side.** `FixSide = "idp" | "sp" | "user" | "idp-or-sp" | "network"`. Granting a user access to an app (assignment) is `"idp"` (an IdP admin does it); `"user"` is reserved for actions the end user takes (re-enter password, complete MFA, use another account).
4. **Registry shape.** New tools export a `RegisteredTool { definition, handler }`; `registry.ts` gets a `MODULE_TOOLS` array (one line per tool) appended after the 10 existing tools, so names/order of existing tools are unchanged.
5. **Pack check.** `scripts/check-pack.sh` hard-codes 10 tools; it is updated to require the two new names and to run `triage_error` once (necessary for `bash scripts/check-pack.sh` to pass).

## Review Focus

- **Error code typed with noise** (`"AADSTS50105: The signed in user..."`, lowercase, surrounding whitespace, code embedded in message text with no `error_code`): triage must still find the exact entry. Pinned in Task 8 (`extracts code from message text`) and Task 1 (`findEntries` prefix/case tests).
- **Unknown code from a known IdP** (`AADSTS99999999`): must not fabricate an entry; return `match: "none"`, the IdP from the code pattern, the vendor's error reference URL, and evidence to collect. Pinned in Task 8.
- **IdP stated by the user conflicts with the code** (`idp: "okta"`, code `AADSTS50105`): the code wins, confidence drops to medium, and a note says so. Pinned in Task 8.
- **Menu paths that could not be confirmed** leaking out as if confirmed: every `pathConfirmed: false` step must carry a note, and `lookupErrorCode`'s remediation text must flag it. Pinned in Task 1 (invariants + adapter test).
- **Real personal data in fixtures** (emails at non-example domains inside XML or inside a JWT payload): pinned in Task 9 (privacy scan test).

---

## File structure after this phase

```
packages/core/src/catalog/
  types.ts        # IdpId, Protocol, FixSide, Verification, EvidenceKind, CodeKind, FixStep, CatalogEntry, IdpInfo, EvidenceInstructions
  idps.ts         # IDP_INFO: name, protocols, host/path hints, code regex, error reference URL, log evidence kind, fixture paths
  saml.ts         # SAML 2.0 status URNs (OASIS saml-core-2.0-os §3.2.2.2)
  entra.ts okta.ts google.ts adfs.ts ping.ts   # one CatalogEntry[] per IdP
  evidence.ts     # EVIDENCE: capture instructions per EvidenceKind
  index.ts        # CATALOG, findEntries, extractErrorCodes, matchMessage, detectIdp, getEvidence, evidenceFor
  coverage.ts     # listCoverage()
packages/core/src/validators/error-codes.ts   # adapter over the catalog (same exports)
packages/core/src/tools/triage-tool.ts        # triage_error
packages/core/src/tools/evidence-tool.ts      # collect_evidence_instructions
packages/core/src/tools/types.ts              # + ToolHandler, RegisteredTool
packages/core/src/tools/registry.ts           # + MODULE_TOOLS
packages/core/src/method.ts                   # + screenshot-first triage flow
packages/core/tests/catalog/*.test.ts, tests/tools/*.test.ts, tests/fixtures/idp-fixtures.test.ts
fixtures/{entra,okta,google,adfs,ping}/       # saml-response.xml, idp-metadata.xml, sp-metadata.xml, id-token.jwt (+ entra/okta saml-response-audience-mismatch.xml)
scripts/check-pack.sh                         # tool-count check updated
```

---

### Task 1: Catalog foundation, SAML status URNs, compatibility adapter, coverage export

**Files:**
- Create: `packages/core/src/catalog/{types,idps,saml,entra,okta,google,adfs,ping,evidence,index,coverage}.ts` (IdP files and `evidence.ts` export empty arrays for now)
- Modify: `packages/core/src/validators/error-codes.ts`, `packages/core/src/index.ts`, `packages/core/src/tools/registry.ts` (only the `lookup_error_code` description: drop the `invalid_audience` example, mention Entra, Okta, Google, ADFS, Ping codes and SAML status URNs)
- Test: `packages/core/tests/catalog/catalog.test.ts`, `packages/core/tests/catalog/invariants.test.ts`

**Interfaces (Produces):**

```ts
// catalog/types.ts
export type IdpId = "entra" | "okta" | "google" | "adfs" | "ping" | "saml";   // "saml" = SAML 2.0 standard, IdP-neutral
export type VendorIdp = Exclude<IdpId, "saml">;
export type Protocol = "saml" | "oidc" | "both";
export type FixSide = "idp" | "sp" | "user" | "idp-or-sp" | "network";
export type Verification = "live-tenant" | "vendor-docs";
export type CodeKind = "vendor-code" | "status-urn" | "oauth-error" | "event-id" | "message-only";
export type EvidenceKind = "saml-tracer" | "har-chrome" | "har-firefox" | "har-edge" | "har-safari"
  | "entra-sign-in-logs" | "okta-system-log" | "adfs-event-log" | "google-audit-log" | "ping-logs";
export interface FixStep {
  side: Exclude<FixSide, "idp-or-sp">; // who performs this step
  action: string;                       // imperative, specific
  menuPath?: string;                    // console path, segments joined by " > ", e.g. "Microsoft Entra admin center > Entra ID > Enterprise apps > [your app] > Users and groups"
  pathConfirmed: boolean;               // true only if the path is stated in sourceUrl (or step sourceUrl); true when no menuPath
  note?: string;                        // required when pathConfirmed is false
  sourceUrl?: string;                   // only when the step comes from a different page than the entry
}
export interface CatalogEntry {
  code: string; aliases?: string[]; codeKind: CodeKind;
  idp: IdpId; protocol: Protocol;
  title: string;            // short, under 80 chars
  description: string;      // what the error means, per vendor docs
  messagePatterns: string[];// lowercase substrings of the vendor's error text; may be empty
  causes: string[];         // ranked, most common first, at least 1
  fixSide: FixSide; severity: Severity;
  fixSteps: FixStep[];      // at least 1
  solvableFromScreenshot: boolean; // can the fix be chosen from the code alone?
  evidenceIfUnsolved: EvidenceKind[];
  sourceUrl: string; verification: Verification;
  unconfirmed?: string;     // what could not be confirmed in vendor docs
}
export interface IdpInfo {
  idp: IdpId; name: string; protocols: Protocol[];
  hostSuffixes: string[];   // lowercase host suffixes, e.g. "login.microsoftonline.com", ".okta.com"
  pathHints: string[];      // lowercase URL path substrings, e.g. "/adfs/ls", "/idp/sso.saml2"
  codePattern?: RegExp;     // e.g. /\bAADSTS\d{5,9}\b/i
  errorReferenceUrl: string;// vendor's error reference page
  logEvidence?: EvidenceKind;
  fixtures: string[];       // repo-relative paths, filled in by Task 9
}
export interface EvidenceInstructions {
  kind: EvidenceKind; title: string; appliesTo: string; whenToUse: string;
  steps: string[]; whatToSend: string; privacyWarning: string;
  sourceUrl: string; extraSourceUrls?: string[]; verification: Verification; unconfirmed?: string;
}

// catalog/index.ts
export const CATALOG: readonly CatalogEntry[];                 // saml + all IdP files
export function findEntries(code: string, idp?: IdpId): CatalogEntry[];
export function extractErrorCodes(text: string): string[];     // codes found in free text, in order of appearance, deduped
export function matchMessage(text: string, idp?: IdpId): CatalogEntry[]; // ranked by matched pattern length, desc
export function detectIdp(facts: { url?: string; code?: string }): { idp: VendorIdp; source: "url" | "code" } | null;
export function getEvidence(kind: EvidenceKind): EvidenceInstructions | undefined;
export { IDP_INFO } from "./idps.js";  // Record<IdpId, IdpInfo>
export { EVIDENCE } from "./evidence.js"; // readonly EvidenceInstructions[]

// catalog/coverage.ts
export interface CoverageEntry { code: string; title: string; codeKind: CodeKind; protocol: Protocol; fixSide: FixSide; verification: Verification; sourceUrl: string; fullyConfirmed: boolean }
export interface IdpCoverage { idp: IdpId; name: string; protocols: Protocol[]; entryCount: number; verification: Verification; verificationCounts: Record<Verification, number>; unconfirmedCount: number; errorReferenceUrl: string; fixtures: string[]; entries: CoverageEntry[] }
export interface CoverageReport { idps: IdpCoverage[]; evidence: { kind: EvidenceKind; title: string; sourceUrl: string; verification: Verification }[]; totals: { entries: number; unconfirmed: number } }
export function listCoverage(): CoverageReport;

// validators/error-codes.ts (same export names as today)
export interface ErrorCodeInfo { protocol; description; commonCauses: string[]; remediation: string[]; affectedSystem: AffectedSystem; severity: Severity;
  code: string; idp: IdpId; title: string; fixSide: FixSide; sourceUrl: string; verification: Verification; unconfirmed?: string }
export function lookupErrorCode(code: string, idp?: IdpId): ErrorCodeInfo | null;
export function listKnownCodes(): string[];  // every entry's code
```

Semantics to implement:
- `findEntries`: trim; compare case-insensitively against `code` and `aliases`; also accept input that starts with a code followed by a non-word char (`"AADSTS50105: ..."`). Entries whose `idp === idp` sort first, then `"saml"`, then others.
- `extractErrorCodes`: every `IDP_INFO[*].codePattern` match, SAML URNs (`urn:oasis:names:tc:SAML:2.0:status:[A-Za-z]+`), plus any catalog `code`/alias with `codeKind` `"oauth-error"` or `"vendor-code"` appearing as a whole word (case-insensitive). Normalise AADSTS/E-codes/MSIS to upper case.
- `detectIdp`: URL (with or without scheme) host suffix match first, then path hints, then code pattern. Unparsable URL → try code.
- `IdpInfo.fixtures` are empty arrays until Task 9.
- Adapter `remediation`: one string per fix step: `"<action>"` + `" (<menuPath>)"` if present + `" [menu path not confirmed in vendor docs: <note>]"` when `pathConfirmed` is false. `affectedSystem`: idp→"idp", sp→"sp", network→"network", idp-or-sp→"config", user→"unknown". `commonCauses` = `causes`.
- `listCoverage().idps` order: entra, okta, google, adfs, ping, saml. `verification` is `"live-tenant"` only when every entry is; `fullyConfirmed` = no `unconfirmed` and every step `pathConfirmed`; `unconfirmedCount` counts entries not fully confirmed.

`saml.ts` content: one entry per status code in SAML core 2.0 §3.2.2.2 (top-level: Success, Requester, Responder, VersionMismatch; second-level: AuthnFailed, InvalidAttrNameOrValue, InvalidNameIDPolicy, NoAuthnContext, NoAvailableIDP, NoPassive, NoSupportedIDP, PartialLogout, ProxyCountExceeded, RequestDenied, RequestUnsupported, RequestVersionDeprecated, RequestVersionTooHigh, RequestVersionTooLow, ResourceNotRecognized, TooManyResponses, UnknownAttrProfile, UnknownPrincipal, UnsupportedBinding), `code` = full URN, `codeKind: "status-urn"`, `idp: "saml"`, `sourceUrl: "https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf"`. Descriptions follow the spec's wording; fix steps have no `menuPath` and tell the reader to look up the IdP-specific error (IdP sign-in log) because the URN alone does not name the console setting. Causes beyond the spec's meaning go in only where widely documented; state in `unconfirmed` that causes are general practice when they are not in the spec.

- [ ] **Step 1: Write failing tests.** `catalog.test.ts`:
  - `findEntries("urn:oasis:names:tc:SAML:2.0:status:AuthnFailed")[0].idp === "saml"`; lowercase input and `"urn:...:AuthnFailed - extra"` find the same entry; `findEntries("nope")` is `[]`.
  - `extractErrorCodes("Error AADSTS50105: x and E0000004 and urn:oasis:names:tc:SAML:2.0:status:Responder")` equals `["AADSTS50105","E0000004","urn:oasis:names:tc:SAML:2.0:status:Responder"]`; `"aadsts50105"` → `["AADSTS50105"]`.
  - `detectIdp({url:"https://login.microsoftonline.com/abc/saml2"})` → `{idp:"entra",source:"url"}`; `"acme.okta.com/app/x"` → okta; `"accounts.google.com/o/saml2/idp"` → google; `"https://sts.example.com/adfs/ls/?SAMLRequest=x"` → adfs; `"https://auth.pingone.com/env/saml20/idp/sso"` → ping; `"https://sso.example.com/idp/SSO.saml2"` → ping; `{code:"MSIS7012"}` → `{idp:"adfs",source:"code"}`; `{url:"https://app.example.com"}` → null.
  - `lookupErrorCode("urn:oasis:names:tc:SAML:2.0:status:Requester")` returns an object with `protocol:"saml"`, `idp:"saml"`, non-empty `remediation`, and `sourceUrl` starting with `https://docs.oasis-open.org/`; `listKnownCodes()` contains it and does not contain `"invalid_audience"`.
  - Adapter flagging: a test builds an `ErrorCodeInfo` through an exported pure helper `toErrorCodeInfo(entry: CatalogEntry): ErrorCodeInfo` (export it from error-codes.ts) with a step `{pathConfirmed:false, note:"x"}` and asserts the remediation string contains `"menu path not confirmed"`.
  - `listCoverage()` has 6 idps in the stated order; saml `entryCount` is 23; `totals.entries === CATALOG.length`.
  `invariants.test.ts` (loops over every `CATALOG` entry and every `EVIDENCE` item, so it guards Tasks 2–7 too): `sourceUrl` is `https://` and its host is in the allow-list from Global Constraints; `verification === "vendor-docs"`; `causes.length >= 1`; `fixSteps.length >= 1`; each step with `pathConfirmed === false` has a non-empty `note`; each step without `menuPath` has `pathConfirmed === true`; `messagePatterns` are lowercase; message-only codes match `/^(entra|okta|google|adfs|ping):msg:[a-z0-9-]+$/`; no two entries share `idp`+code (case-insensitive, including aliases); `evidenceIfUnsolved` kinds exist in `EVIDENCE` once `EVIDENCE` is non-empty; evidence `steps.length >= 2`.
- [ ] **Step 2:** `npx vitest run packages/core/tests/catalog` → FAIL (modules missing).
- [ ] **Step 3:** Implement the files above. Fetch the OASIS PDF (or the HTML mirror on docs.oasis-open.org) to write the 23 URN entries. Export from `packages/core/src/index.ts`: all types from `catalog/types.ts`, `CATALOG`, `IDP_INFO`, `EVIDENCE`, `findEntries`, `extractErrorCodes`, `matchMessage`, `detectIdp`, `getEvidence`, `listCoverage` and coverage types, plus existing `lookupErrorCode`, `listKnownCodes`, `ErrorCodeInfo`.
- [ ] **Step 4:** `npm run build && npm test` → all pass (registry test still passes: `lookup_error_code` returns `success: true` with `found: false` until Task 2 adds AADSTS50105).
- [ ] **Step 5:** Commit `feat(core): add error catalog foundation with SAML status codes and coverage export`.

---

### Tasks 2–6: Per-IdP catalog research (one task each; independent; may run in parallel)

| Task | File | Target count | Must include (if the vendor docs confirm them) | Start from |
|---|---|---|---|---|
| 2 Entra ID | `catalog/entra.ts` | 20–30 | AADSTS50105, 700016, 50011, 75011, 50020, 53003, 50076, 50126, 65001, 7000215, 50034, 50057, 90072, 750054, 50107, 50008, 500113, 90094, 50053, 50055 | https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes and the Entra SSO troubleshooting articles under learn.microsoft.com/en-us/troubleshoot/entra/ |
| 3 Okta | `catalog/okta.ts` | 15–25 | E0000004, E0000006, E0000011, the OIDC "redirect_uri must be a Login redirect URI" error, "user is not assigned to the client application", the SAML "not assigned this app" / app-access error page, policy-evaluation denial | https://developer.okta.com/docs/reference/error-codes/ , help.okta.com SAML/OIDC troubleshooting |
| 4 Google Workspace | `catalog/google.ts` | 8–15 | app_not_configured_for_user, app_not_enabled_for_user, redirect_uri_mismatch, invalid_client, admin_policy_enforced, org_internal | support.google.com/a SAML app error articles; developers.google.com/identity OAuth error docs |
| 5 ADFS | `catalog/adfs.ts` | 8–15 | the relying-party-not-found / MSIS7012-family errors, Event ID 364, certificate/signing errors, token-replay / clock errors, claims rules issues | learn.microsoft.com/en-us/windows-server/identity/ad-fs/troubleshooting/* |
| 6 PingFederate/PingOne | `catalog/ping.ts` | 8–15 | PingOne SAML/OIDC sign-on errors (application not found, redirect URI mismatch, user lacks access/policy), PingFederate connection/partner-not-found and signature errors | docs.pingidentity.com (PingFederate, PingOne), apidocs.pingidentity.com |

"Must include" is a prioritised starting list, not a licence to invent: drop any code the vendor docs do not confirm and say so in the task report. Frequency over count: choose the codes support engineers hit most (assignment, redirect/reply URL, audience/identifier, certificate/signature, MFA/Conditional Access, consent, user disabled/locked/not found, clock skew).

**Files (each task):** Modify `packages/core/src/catalog/<idp>.ts`; Test `packages/core/tests/catalog/<idp>.test.ts`. Touch no other file.

**Interfaces:** Consumes `CatalogEntry`, `FixStep`, `EvidenceKind` from Task 1; exports `export const <IDP>_ENTRIES: CatalogEntry[]` (names: `ENTRA_ENTRIES`, `OKTA_ENTRIES`, `GOOGLE_ENTRIES`, `ADFS_ENTRIES`, `PING_ENTRIES`, already imported by `catalog/index.ts`).

Research rules (each entry):
- Fetch the page you cite. `sourceUrl` = the page that states the code's meaning and (ideally) the fix. A fix step from another page sets its own `sourceUrl`.
- Menu paths: copy the vendor's current wording (for Entra, current Learn articles use "Entra ID > Enterprise apps"; older articles say "Identity > Applications > Enterprise applications": use what the cited page says and do not mix). `pathConfirmed: true` only if the cited page states that path. Otherwise `pathConfirmed: false` with a `note` saying what is unconfirmed.
- `messagePatterns`: short lowercase fragments of the vendor's exact error text, from the docs.
- `solvableFromScreenshot`: true when the code alone points to one fix (e.g. AADSTS50105); false when it has several plausible causes needing logs/trace (then list `evidenceIfUnsolved`, IdP log first).
- No fabricated codes, URLs, or menu paths. Record doubts in `unconfirmed`.

- [ ] **Step 1: Write failing test** `<idp>.test.ts`: `<IDP>_ENTRIES.length` within the target range; every entry has `idp === "<idp>"`; for each must-include code you confirmed, `findEntries(code, "<idp>")[0].code` equals it; one realistic message-text sample per message-only entry returns that entry first from `matchMessage(sample, "<idp>")`.
- [ ] **Step 2:** `npx vitest run packages/core/tests/catalog/<idp>.test.ts` → FAIL.
- [ ] **Step 3:** Research and write the entries.
- [ ] **Step 4:** `npx vitest run packages/core/tests/catalog` → PASS (includes invariants).
- [ ] **Step 5:** Commit only your two files: `git add <files> && git commit -m "feat(core): add <IdP> error catalog" -- <files>`.

Task report must list: entry count, codes dropped as unconfirmable, entries with `unconfirmed` or `pathConfirmed: false`.

---

### Task 7: Evidence capture instructions and `collect_evidence_instructions`

**Files:**
- Modify: `packages/core/src/catalog/evidence.ts`, `packages/core/src/tools/types.ts`, `packages/core/src/tools/registry.ts`, `packages/core/tests/registry.test.ts`
- Create: `packages/core/src/tools/evidence-tool.ts`, `packages/core/tests/tools/evidence-tool.test.ts`

**Interfaces:**
- Produces in `tools/types.ts`: `export type ToolHandler = (input: Record<string, unknown>) => ToolResult | Promise<ToolResult>;` and `export interface RegisteredTool { definition: ToolDefinition; handler: ToolHandler }`.
- `registry.ts`: `const MODULE_TOOLS: RegisteredTool[] = [ COLLECT_EVIDENCE_TOOL, ];` (one line per tool); handlers merged into `HANDLERS`, definitions appended to `TOOL_DEFINITIONS` after the 10 existing ones.
- `evidence-tool.ts`: `export const COLLECT_EVIDENCE_TOOL: RegisteredTool` and `export function evidenceFor(opts: { kind?: EvidenceKind; idp?: VendorIdp | "unknown"; browser?: Browser }): EvidenceInstructions[]` where `export type Browser = "chrome" | "firefox" | "edge" | "safari" | "other"`. Also `export function harKindFor(browser?: Browser): EvidenceKind` (chrome/other/undefined → har-chrome).
- Tool name `collect_evidence_instructions`; input properties: `kind` (enum of the 10 EvidenceKinds), `idp` (enum entra, okta, google, adfs, ping, unknown), `browser` (enum chrome, firefox, edge, safari, other); none required.
- Output `data`: `{ instructions: EvidenceInstructions[] }` when kind/idp/browser given; with no input, `{ available: { kind, title, whenToUse }[] }` for all 10.
- `evidenceFor` rules: kind → that one; else idp (not unknown) → [IDP_INFO[idp].logEvidence, "saml-tracer", harKindFor(browser)]; idp unknown/absent with browser → ["saml-tracer", harKindFor(browser)].

`EVIDENCE` content (research, one item per EvidenceKind, all `vendor-docs`): SAML-tracer (Firefox add-on / Chrome extension; source: the add-on's official listing or a vendor IdP article that documents it, e.g. a Microsoft Learn or Okta help page on capturing SAML traces), HAR export for Chrome (developer.chrome.com DevTools network docs), Firefox (firefox-source-docs.mozilla.org network monitor), Edge (learn.microsoft.com Edge DevTools), Safari (developer.apple.com Safari Web Inspector or support.apple.com), Entra sign-in logs (learn.microsoft.com: filter by Request ID / Correlation ID / date), Okta System Log (help.okta.com: filter by time, user, event), ADFS event log (learn.microsoft.com: AD FS/Admin log, enabling debug tracing/auditing), Google Workspace audit log (support.google.com/a: SAML log events / OAuth log events), Ping logs (docs.pingidentity.com: PingFederate server/audit log locations; PingOne audit). Each `privacyWarning` says HAR/SAML traces contain cookies, tokens and personal data; give the file path to the tool rather than pasting it, and never post it publicly. Steps that use the screenshot's correlation/request ID and timestamp should say so.

- [ ] **Step 1: Failing tests.** `evidence-tool.test.ts`: `EVIDENCE` has exactly the 10 kinds; `evidenceFor({idp:"entra"}).map(e=>e.kind)` equals `["entra-sign-in-logs","saml-tracer","har-chrome"]`; `evidenceFor({idp:"okta",browser:"safari"})` ends with `"har-safari"`; `executeTool("collect_evidence_instructions", {kind:"har-firefox"})` → `data.instructions[0].kind === "har-firefox"`; `executeTool(..., {})` → `data.available.length === 10`; `executeTool(..., {browser:"opera"})` → `success:false` with `INVALID_INPUT`. `registry.test.ts`: tool-name list becomes the 10 existing names followed by `"collect_evidence_instructions"` (Task 8 inserts `"triage_error"` before it).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `npm run build && npm test` → PASS.
- [ ] **Step 5:** Commit `feat(core): add evidence capture instructions and collect_evidence_instructions tool`.

---

### Task 8: `triage_error` tool, audit method, pack check

**Files:**
- Create: `packages/core/src/tools/triage-tool.ts`, `packages/core/tests/tools/triage-tool.test.ts`
- Modify: `packages/core/src/tools/registry.ts` (add `TRIAGE_ERROR_TOOL,` as the first `MODULE_TOOLS` line), `packages/core/tests/registry.test.ts`, `packages/core/src/method.ts`, `packages/core/src/index.ts` (export `triageError`, `TriageFacts`, `TriageResult`, `evidenceFor`, `Browser`), `scripts/check-pack.sh`

**Interfaces:**
- Consumes: Task 1 index functions, Task 7 `evidenceFor`, `harKindFor`, `RegisteredTool`.
- Produces:

```ts
export interface TriageFacts { error_code?: string; message_text?: string; idp?: VendorIdp | "unknown"; url?: string; correlation_id?: string; timestamp?: string; browser?: Browser }
export interface TriageResult {
  match: "exact" | "message" | "none"; confidence: "high" | "medium" | "low";
  idp: IdpId | "unknown"; idpSource: "input" | "url" | "code" | "entry" | "none";
  code?: string; entry?: CatalogEntry; alternatives: { code: string; idp: IdpId; title: string }[]; // max 3
  causes: string[]; fixSide: FixSide | "unknown"; fixSteps: FixStep[];
  sourceUrl?: string; verification?: Verification; unconfirmed?: string;
  solvableNow: boolean; reason: string;
  nextEvidence: EvidenceInstructions[];
  identifiers: { correlationId?: string; timestamp?: string; howToUse?: string };
  notes: string[];
}
export function triageError(facts: TriageFacts): TriageResult;
export const TRIAGE_ERROR_TOOL: RegisteredTool; // name "triage_error"
```

Tool schema properties: `error_code`, `message_text`, `url`, `correlation_id`, `timestamp` (strings), `idp` (enum entra, okta, google, adfs, ping, unknown), `browser` (enum chrome, firefox, edge, safari, other). None required; the handler returns `success:false, error: "Provide at least one of error_code, message_text or url."` when all three are empty. Description says: call with facts read from a screenshot of an SSO error page; use the result's fix steps verbatim and its verification label.

Algorithm:
1. Codes = `error_code` (if given) then `extractErrorCodes(message_text)`. IdP hint = `facts.idp` (not "unknown") → source "input"; else `detectIdp({url, code: codes[0]})`.
2. First code with `findEntries(code, idpHint)` non-empty → `match:"exact"`; `confidence:"high"`, except `"medium"` with a note when the user-stated IdP differs from the entry's IdP (entry idp ≠ "saml"). Result `idp` = entry idp for vendor entries (source "entry" if no hint), else the hint. Other entries with the same code go to `alternatives`.
3. Else `matchMessage(message_text, idpHint)` → first is the entry, `match:"message"`, `confidence: "medium"` if exactly one match else `"low"`, rest (max 3) in `alternatives`.
4. Else `match:"none"`, `confidence:"low"`; if a code was seen, note `Code <code> is not in the catalog; check <IDP_INFO[idp].errorReferenceUrl>` (or a generic note when IdP unknown). Never fabricate causes/steps: `causes: []`, `fixSteps: []`, `fixSide: "unknown"`.
5. `solvableNow` = `confidence === "high" && entry.solvableFromScreenshot`. `reason` explains in one sentence.
6. `nextEvidence` = `[]` when solvable; else `entry.evidenceIfUnsolved` (if non-empty), otherwise `evidenceFor({ idp, browser })`; replace any `har-*` with `harKindFor(browser)` when browser given; dedupe, resolve via `getEvidence`.
7. `identifiers.howToUse`: when `correlation_id` or `timestamp` is given and the IdP has `logEvidence`, `"Search the <evidence title> for this ID/time; see nextEvidence or collect_evidence_instructions kind <kind>."`.
8. Add a note when `entry.verification === "vendor-docs"`: `"Fix steps are from vendor documentation and not yet verified in a live tenant."`, and one when any step has `pathConfirmed:false`.

`method.ts`: insert, before `### SAML base64 input`, a section `### Screenshot or error page (most common start)`: read error code, message, host/URL, correlation/request ID, timestamp, IdP; call `triage_error`; if `solvableNow`, report the cause, who fixes it and the fix steps verbatim with their verification label, then `generate_diagnosis_report`; if not, give the user `nextEvidence` steps (call `collect_evidence_instructions` for other browsers/logs) and stop until they return with it. Note that screenshots are not masked: suggest cropping to the error box. Add rules under REMEDIATION STYLE: use catalog fix steps verbatim; never invent menu paths; if a step is marked unconfirmed, say so. Change "### Error code input" step 1 to `triage_error` (with `error_code`) or `lookup_error_code`. Keep the `## ANALYSIS METHODOLOGY` heading.

`check-pack.sh`: replace the `length !== 10` test with: names include `triage_error` and `collect_evidence_instructions`, and `executeTool("triage_error", { error_code: "AADSTS50105" })` returns `success` with `data.match === "exact"`.

- [ ] **Step 1: Failing tests** (`triage-tool.test.ts`):
  - `exact code`: `{error_code:"AADSTS50105"}` → match exact, confidence high, idp entra, `fixSide:"idp"`, `solvableNow:true`, `nextEvidence:[]`, `fixSteps.length>0`, `sourceUrl` on learn.microsoft.com.
  - `extracts code from message text`: `{message_text:"Sorry... AADSTS50105: Your administrator has configured..."}` → same entry.
  - `noisy code`: `{error_code:"  aadsts50105: the signed in user  "}` → exact.
  - `unknown code`: `{error_code:"AADSTS99999999"}` → match none, idp entra (source "code"), `causes:[]`, `fixSteps:[]`, `solvableNow:false`, a note containing the Entra error reference URL, `nextEvidence[0].kind === "entra-sign-in-logs"`.
  - `idp conflict`: `{error_code:"AADSTS50105", idp:"okta"}` → exact, confidence medium, note mentions the conflict.
  - `message only`: a message-only Okta sample from Task 3's test → match message, idp okta.
  - `url only`: `{url:"https://example.okta.com/app/x/sso/saml"}` → match none, idp okta (source url), nextEvidence kinds `["okta-system-log","saml-tracer","har-chrome"]`.
  - `browser`: unsolved case with `browser:"firefox"` → nextEvidence contains `har-firefox` and no `har-chrome`.
  - `identifiers`: `{error_code:"AADSTS50105", correlation_id:"abc", timestamp:"2026-11-15T10:00:00Z"}` → `identifiers.correlationId === "abc"` and `howToUse` mentions sign-in logs.
  - `empty`: `executeTool("triage_error", {})` → success false with the message above.
  - `registry.test.ts`: names = 10 existing + `["triage_error","collect_evidence_instructions"]`; `AUDIT_METHOD` contains `"triage_error"` and `"collect_evidence_instructions"`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `npm run build && npm test && bash scripts/check-pack.sh` → all pass, `PACK CHECK PASSED`.
- [ ] **Step 5:** Commit `feat(core): add triage_error tool and screenshot-first triage flow`.

---

### Task 9: Per-IdP fixtures and fixture tests

**Files:**
- Create: `fixtures/{entra,okta,google,adfs,ping}/{saml-response.xml,idp-metadata.xml,sp-metadata.xml,id-token.jwt}`, `fixtures/entra/saml-response-audience-mismatch.xml`, `fixtures/okta/saml-response-audience-mismatch.xml`, `packages/core/tests/fixtures/idp-fixtures.test.ts`
- Modify: `packages/core/src/catalog/idps.ts` (fill each `fixtures` array with these repo-relative paths)

Model each file on the IdP's real format, from vendor docs (each file starts with an XML comment `FIXTURE (synthetic): modeled on <IdP> <format>, see <vendor doc URL>`; JWT files are a single line):
- Entra: issuer `https://sts.windows.net/<fake-tenant-guid>/`, metadata entityID same, SSO `https://login.microsoftonline.com/<tenant>/saml2`, Entra claim URIs (`http://schemas.microsoft.com/identity/claims/objectidentifier`, `.../tenantid`, `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`, etc.); id token v2.0 claims (`iss https://login.microsoftonline.com/<tenant>/v2.0`, `tid`, `oid`, `preferred_username`, `ver:"2.0"`).
- Okta: issuer `http://www.okta.com/exk<fake>`, SSO `https://example.okta.com/app/<app>/exk<fake>/sso/saml`; id token with `iss https://example.okta.com` or `/oauth2/default`, `sub 00u…`, `ver:1`, `idp`, `amr`.
- Google: issuer `https://accounts.google.com/o/saml2?idpid=<fake>`, SSO `https://accounts.google.com/o/saml2/idp?idpid=<fake>`; id token `iss https://accounts.google.com`, `azp`, `hd`, `email_verified`.
- ADFS: issuer `http://adfs.example.com/adfs/services/trust`, SSO `https://adfs.example.com/adfs/ls/`; id token `iss https://adfs.example.com/adfs`, `upn`, `unique_name`, `appid`.
- Ping: PingFederate SAML (issuer = entity ID such as `https://sso.example.com`, SSO `https://sso.example.com/idp/SSO.saml2`); PingOne OIDC id token `iss https://auth.pingone.com/<fake-env-guid>/as`, `env`, `org`.
- Each response: status Success, signed shape (`ds:Signature` with placeholder `SignatureValue`), issuer = IdP metadata entityID, `Audience` = SP metadata entityID, `Destination`/`Recipient` = SP ACS URL, NameID format listed in both metadata files. Certificates: self-signed, generated locally with `openssl req -x509` and subject CN `<IdP> Synthetic Test Signing` (no real certs). People: invented names at `example.com` style domains. JWT signature segment is a fake base64url string; `exp` in the past is fine.
- Audience-mismatch variants: identical to `saml-response.xml` except `Audience` has a trailing slash added.

- [ ] **Step 1: Failing test** `idp-fixtures.test.ts`, `describe.each` over the five IdPs:
  - `parseSamlXml(response).parseErrors` is empty, `statusCode` ends with `:Success`, one assertion.
  - `executeTool("compare_metadata", {...values from parseSamlXml, parseIdpMetadata, parseSpMetadata})` → every check `passed`, and at least issuer, audience, destination checks present.
  - `parseIdpMetadata(...).certificates.length >= 1`, SSO URL present.
  - `decodeJwt(token)` has no errors; `payload.iss` matches the per-IdP regex above.
  - `detectIdp({url: idpMetadata SSO URL})?.idp` equals the IdP (proves URL detection on real-format hosts).
  - every path in `IDP_INFO[idp].fixtures` exists.
  - Privacy scan: for every file in `fixtures/<idp>/` (and the decoded JWT payload JSON), every email-like string `/[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})/gi` has a domain equal to or ending with `example.com`, `example.org` or `example.net`.
  - Entra and Okta audience-mismatch variants → compare_metadata audience check `passed:false`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Create the fixtures; fill `IDP_INFO.*.fixtures`.
- [ ] **Step 4:** `npm test` → PASS (old fixture tests untouched).
- [ ] **Step 5:** Commit `test(fixtures): add synthetic per-IdP SAML, metadata and JWT fixtures`.

---

## Execution order

Task 1 first. Then Tasks 2–6, 7 and 9 are independent (each touches only its own files; Task 7 and Task 9 each touch one shared file not touched by the others). Task 8 last (needs 2, 3 and 7). Final: whole-branch review, one fix wave, `npm run build && npm test && bash scripts/check-pack.sh`.
