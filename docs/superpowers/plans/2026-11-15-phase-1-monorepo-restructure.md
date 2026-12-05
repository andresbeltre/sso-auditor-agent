# Phase 1: Monorepo Restructure Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Split the single-package repo into npm workspaces with `@sso-auditor/core` (library) and `@sso-auditor/cli` (today's CLI), with no change in CLI behavior.

**Architecture:** Core holds parsers, validators, the error catalog, tool definitions/handlers/validation and the audit method text, with no AI or CLI dependencies and a provider-neutral `ToolDefinition` type. The CLI package holds the Claude agent loop, the commander CLI and the formatter, imports everything else from `@sso-auditor/core`, and maps core tool definitions to Anthropic beta tools (adding `eager_input_streaming`). The MCP package is Phase 3, not this plan.

**Tech Stack:** TypeScript (NodeNext, ESM, strict), npm workspaces, TypeScript project references (`tsc -b`), vitest, `@anthropic-ai/sdk` ^1.8.0.

**Spec:** `docs/superpowers/specs/2026-11-15-multi-client-sso-auditor-design.md` (roadmap: `docs/superpowers/plans/2026-11-15-roadmap.md`)

## Global Constraints

- Node ≥ 20, ESM (`"type": "module"`), keep the existing strict compiler options from `tsconfig.json` verbatim in `tsconfig.base.json`.
- Package names: `@sso-auditor/core`, `@sso-auditor/cli`. CLI bin name: `sso-auditor`.
- Lockstep versions: every package at `0.1.0`; `@sso-auditor/cli` depends on `"@sso-auditor/core": "0.1.0"` (exact, not `*`, not `file:`).
- Dependency direction: `cli → core` only. Core must not depend on `@anthropic-ai/sdk`, `chalk`, `commander` or `dotenv`, and makes no network or AI calls.
- License MIT on every package. Each published package ships only `dist` (`"files": ["dist"]`).
- CLI request settings stay exactly as in the current `src/agent/agent.ts`: model default `claude-opus-5-5`, effort from `ANTHROPIC_EFFORT` default `medium`, `max_tokens` 64000, adaptive thinking with `display: "summarized"`, betas `["server-side-fallback-2026-07-01"]`, `fallbacks: "default"`, refusal and `max_tokens` stop handling, `eager_input_streaming: true` on every tool.
- Move files with `git mv` so history follows them.
- Every commit message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

- **Installing only the CLI from npm:** `npm install @sso-auditor/cli` in an empty folder must pull core and give a working `sso-auditor --help`. Pinned by Task 3 Step 3.
- **Using only core from npm:** `import { TOOL_DEFINITIONS, executeTool } from "@sso-auditor/core"` must work in plain Node ESM with types available. Pinned by Task 3 Step 3.
- **Core staying dependency-light:** core must never pull the Anthropic SDK or CLI libraries. Pinned by Task 1 Step 1 (`core-boundaries.test.ts`).
- **Refactor silently changing what the AI sees:** the 10 tool names and their schemas must be unchanged. Pinned by Task 1 Step 1 (`registry.test.ts`).
- **The bin losing its shebang or execute bit in the published tarball:** pinned by Task 3 Step 3 running the installed bin.

---

## File structure after this phase

```
package.json                      # private workspace root
tsconfig.base.json                # shared compiler options
tsconfig.json                     # solution file: references core + cli
vitest.config.ts                  # includes packages/*/tests, aliases @sso-auditor/core to src
packages/core/
  package.json, tsconfig.json
  src/index.ts                    # public API
  src/types.ts                    # InputType, Severity, AffectedSystem, DiagnosisIssue, DiagnosisReport
  src/method.ts                   # AUDIT_METHOD (moved SYSTEM_PROMPT text)
  src/parsers/{saml,metadata,jwt,detect}.ts
  src/validators/{time,error-codes}.ts
  src/tools/{types,registry,saml-tools,metadata-tools,oidc-tools,report-tool}.ts
  tests/parsers/*.test.ts         # moved
  tests/registry.test.ts, tests/core-boundaries.test.ts
packages/cli/
  package.json, tsconfig.json
  src/index.ts                    # moved src/cli/index.ts (bin)
  src/agent/{agent,types,tools}.ts
  src/output/formatter.ts
  tests/agent.test.ts
fixtures/                         # unchanged, stays at repo root
```

Removed: root `src/`, root `tests/`, root `dist/`.

---

### Task 1: Workspace root and `@sso-auditor/core`

**Files:**
- Create: `tsconfig.base.json`, `packages/core/package.json`, `packages/core/tsconfig.json`, `packages/core/src/index.ts`, `packages/core/src/types.ts`, `packages/core/src/method.ts`
- Move (`git mv`): `src/parsers/*` → `packages/core/src/parsers/`, `src/validators/*` → `packages/core/src/validators/`, `src/tools/*` → `packages/core/src/tools/`, `tests/parsers/*` → `packages/core/tests/parsers/`
- Modify: root `package.json` (workspace root), `tsconfig.json` (solution file), `vitest.config.ts`
- Test: `packages/core/tests/registry.test.ts`, `packages/core/tests/core-boundaries.test.ts`

**Interfaces:**
- Produces (exported from `packages/core/src/index.ts`):
  - types `InputType`, `Severity`, `AffectedSystem`, `DiagnosisIssue`, `DiagnosisReport` (moved unchanged from `src/agent/types.ts`)
  - `type ToolResult` (unchanged)
  - `interface ToolDefinition { name: string; description: string; input_schema: { type: "object"; properties?: Record<string, unknown>; required?: string[] } }`
  - `const TOOL_DEFINITIONS: ToolDefinition[]` (the 10 existing definitions, without `eager_input_streaming`)
  - `function validateToolInput(name: string, input: unknown): string | null` (unchanged behavior)
  - `function executeTool(name: string, input: unknown): Promise<ToolResult>` (unchanged behavior)
  - `const TOOL_NAMES: string[]`
  - `const AUDIT_METHOD: string` (exact text of the current `SYSTEM_PROMPT`)
  - parsers/validators: `detectInputType`, `decodeBase64Saml`, `parseSamlXml`, `parseIdpMetadata`, `parseSpMetadata`, `decodeJwt`, `validateTimeConditions`, `lookupErrorCode`, `listKnownCodes`, and their result types

- [ ] **Step 1: Write the failing tests**

`packages/core/tests/registry.test.ts`:
```ts
import { describe, it, expect } from "vitest";
import { TOOL_DEFINITIONS, executeTool, AUDIT_METHOD } from "../src/index.js";

describe("tool registry", () => {
  it("exposes the same 10 tools as before the split", () => {
    expect(TOOL_DEFINITIONS.map((t) => t.name)).toEqual([
      "decode_saml_assertion", "parse_saml_response", "validate_saml_conditions",
      "parse_idp_metadata", "parse_sp_metadata", "compare_metadata",
      "decode_jwt", "validate_oidc_claims", "lookup_error_code", "generate_diagnosis_report",
    ]);
  });
  it("keeps definitions provider-neutral", () => {
    for (const t of TOOL_DEFINITIONS) expect(t).not.toHaveProperty("eager_input_streaming");
  });
  it("validates input before running a handler", async () => {
    expect(await executeTool("lookup_error_code", {})).toEqual({
      success: false, error: 'INVALID_INPUT: Missing required field "code" for "lookup_error_code".',
    });
    const ok = await executeTool("lookup_error_code", { code: "AADSTS50105" });
    expect(ok.success).toBe(true);
  });
  it("exports the audit method text", () => {
    expect(AUDIT_METHOD).toContain("## ANALYSIS METHODOLOGY");
  });
});
```

`packages/core/tests/core-boundaries.test.ts`: read `packages/core/package.json` (path from `import.meta.url`) and assert `dependencies` has none of `@anthropic-ai/sdk`, `chalk`, `commander`, `dotenv`; assert `name === "@sso-auditor/core"`, `version === "0.1.0"`, `files` equals `["dist"]`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `npx vitest run packages/core/tests/registry.test.ts packages/core/tests/core-boundaries.test.ts`
Expected: FAIL (files under `packages/core/src` and `packages/core/package.json` do not exist).

- [ ] **Step 3: Create the workspace root**

Root `package.json`: `"name": "sso-auditor-workspace"`, `"private": true`, `"type": "module"`, `"workspaces": ["packages/*"]`, scripts `build: "tsc -b"`, `typecheck: "tsc -b"`, `test: "vitest run"`, `test:watch: "vitest"`; devDependencies `typescript`, `vitest`, `tsx`, `@types/node`, `@types/jsonwebtoken` (current versions); no runtime dependencies. `tsconfig.base.json`: the current `compilerOptions` minus `outDir`/`rootDir`, plus `"composite": true`. Root `tsconfig.json`: `{ "files": [], "references": [{ "path": "packages/core" }] }` (cli added in Task 2). `vitest.config.ts`: `include: ["packages/*/tests/**/*.test.ts"]` and `resolve.alias` mapping `@sso-auditor/core` to `packages/core/src/index.ts`, so tests don't need a build.

- [ ] **Step 4: Create `@sso-auditor/core` and move code**

`packages/core/package.json`: name `@sso-auditor/core`, version `0.1.0`, `"type": "module"`, `"exports": { ".": { "types": "./dist/index.d.ts", "import": "./dist/index.js" } }`, `"types"`, `"files": ["dist"]`, `"license": "MIT"`, `engines.node ">=20.0.0"`, dependencies limited to what core files import (from the current root deps: `fast-xml-parser`, `@peculiar/x509`, `jsonwebtoken`, `zod`, only those actually imported). `packages/core/tsconfig.json`: extends `../../tsconfig.base.json`, `rootDir: "src"`, `outDir: "dist"`, `include: ["src"]`.

`git mv` the parsers, validators, tools and parser tests. Create `types.ts` with the five shared types from `src/agent/types.ts` and repoint imports of `../agent/types.js` to `../types.js`. Create `method.ts` exporting `AUDIT_METHOD` with the exact text of `src/agent/system-prompt.ts` (then `git rm` the old file in Task 2). In `registry.ts`, replace `Anthropic.Beta.BetaTool` with `ToolDefinition`, drop the `@anthropic-ai/sdk` import, and remove the `eager_input_streaming` mapping and its comment so `TOOL_DEFINITIONS` is the plain array. Fix fixture paths in moved tests (fixtures stay at repo root: `../../../../fixtures/...` from `packages/core/tests/parsers/`). Write `index.ts` exporting the Interfaces list above.

- [ ] **Step 5: Run core tests**

Run: `npx vitest run packages/core`
Expected: PASS: the 51 moved parser tests plus the new registry and boundary tests.

- [ ] **Step 6: Commit**

```bash
git add -A packages/core package.json tsconfig.base.json tsconfig.json vitest.config.ts
git commit -m "refactor: extract @sso-auditor/core package"
```
(Root `src/agent`, `src/cli`, `src/output` still exist and are moved in Task 2; the repo may not type-check between Task 1 and Task 2.)

---

### Task 2: `@sso-auditor/cli`

**Files:**
- Create: `packages/cli/package.json`, `packages/cli/tsconfig.json`, `packages/cli/src/agent/tools.ts`
- Move (`git mv`): `src/cli/index.ts` → `packages/cli/src/index.ts`, `src/agent/agent.ts` → `packages/cli/src/agent/agent.ts`, `src/agent/types.ts` → `packages/cli/src/agent/types.ts`, `src/output/formatter.ts` → `packages/cli/src/output/formatter.ts`
- Delete: `src/agent/system-prompt.ts` (its text now lives in core `AUDIT_METHOD`)
- Modify: root `tsconfig.json` (add `{ "path": "packages/cli" }`)
- Test: `packages/cli/tests/agent.test.ts`

**Interfaces:**
- Consumes: everything listed under Task 1 Produces, imported from `"@sso-auditor/core"`.
- Produces:
  - `packages/cli/src/agent/types.ts`: `AgentInput`, `ToolCall`, `AgentState` (unchanged shapes; `InputType` and `DiagnosisReport` imported from core)
  - `packages/cli/src/agent/tools.ts`: `function toAnthropicTools(defs: ToolDefinition[]): Anthropic.Beta.BetaTool[]` (copies each definition and sets `eager_input_streaming: true`)
  - `packages/cli/src/agent/agent.ts`: `runAgent(input: AgentInput, callbacks?: AgentCallbacks, client?: AgentClient): Promise<AgentState>` where `AgentClient` is the minimal shape `{ beta: { messages: { stream(params): { finalMessage(): Promise<Anthropic.Beta.BetaMessage> } } } }` using the SDK's beta stream params type; default `new Anthropic()`. `system` is `AUDIT_METHOD`.

- [ ] **Step 1: Write the failing test**

`packages/cli/tests/agent.test.ts`. A `fakeClient(responses: Partial<Anthropic.Beta.BetaMessage>[])` records each `stream` call's params and returns the next response from `finalMessage()`.

```ts
it("runs tools, stops at the report and sends the agreed request settings", async () => {
  const client = fakeClient([
    { stop_reason: "tool_use", content: [{ type: "tool_use", id: "t1", name: "lookup_error_code", input: { code: "AADSTS50105" } }] },
    { stop_reason: "tool_use", content: [{ type: "tool_use", id: "t2", name: "generate_diagnosis_report",
        input: { summary: "User not assigned.", protocol: "saml", issues: [] } }] },
  ]);
  const state = await runAgent({ raw: "AADSTS50105", type: "error_code" }, {}, client);
  expect(state.report?.summary).toBe("User not assigned.");
  expect(state.report?.toolCallsUsed).toEqual(["lookup_error_code", "generate_diagnosis_report"]);
  const p = client.calls[0]!;
  expect(p.model).toBe("claude-opus-5-5");
  expect(p.max_tokens).toBe(64000);
  expect(p.output_config).toEqual({ effort: "medium" });
  expect(p.thinking).toEqual({ type: "adaptive", display: "summarized" });
  expect(p.betas).toEqual(["server-side-fallback-2026-07-01"]);
  expect(p.fallbacks).toBe("default");
  expect(p.tools.every((t) => t.eager_input_streaming === true)).toBe(true);
  expect(client.calls).toHaveLength(2);
});

it("stops with an explanatory report on refusal", async () => {
  const client = fakeClient([{ stop_reason: "refusal", content: [], stop_details: { type: "refusal", category: "cyber", explanation: "" } }]);
  const state = await runAgent({ raw: "x", type: "unknown" }, {}, client);
  expect(state.iterations).toBe(1);
  expect(state.report?.summary).toContain("declined");
  expect(state.report?.summary).toContain("cyber");
});

it("does not run tools when output hit max_tokens", async () => {
  const client = fakeClient([{ stop_reason: "max_tokens", content: [{ type: "tool_use", id: "t1", name: "lookup_error_code", input: { code: "AADSTS50105" } }] }]);
  const state = await runAgent({ raw: "AADSTS50105", type: "error_code" }, {}, client);
  expect(state.toolCalls).toHaveLength(0);
});
```
(Cast the partial responses as needed; tests must not set `ANTHROPIC_MODEL` or `ANTHROPIC_EFFORT`.)

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run packages/cli`
Expected: FAIL (`packages/cli/src/agent/agent.js` not found).

- [ ] **Step 3: Create the package and move code**

`packages/cli/package.json`: name `@sso-auditor/cli`, version `0.1.0`, `"type": "module"`, `"bin": { "sso-auditor": "./dist/index.js" }`, `"files": ["dist"]`, `"license": "MIT"`, `engines.node ">=20.0.0"`, dependencies `"@sso-auditor/core": "0.1.0"`, `@anthropic-ai/sdk` `^1.8.0`, `chalk`, `commander`, `dotenv` (current versions); scripts `dev: "tsx src/index.ts"`, and the three `demo:*` scripts with fixture paths rewritten relative to `packages/cli` (`../../fixtures/...`). `packages/cli/tsconfig.json`: extends base, `rootDir: "src"`, `outDir: "dist"`, `references: [{ "path": "../core" }]`.

`git mv` the four files. Repoint imports to `"@sso-auditor/core"` (parsers, `executeTool`, `TOOL_DEFINITIONS`, `AUDIT_METHOD`, shared types) and to local `./agent/...`, `./output/...`. Add `toAnthropicTools` and use `toAnthropicTools(TOOL_DEFINITIONS)` in the request. Add the optional `client` parameter to `runAgent`. `git rm src/agent/system-prompt.ts`. Keep the shebang on `packages/cli/src/index.ts`. Root `package.json`: add convenience scripts `demo:broken`, `demo:expired`, `demo:error` that run `npm run <name> -w @sso-auditor/cli`.

- [ ] **Step 4: Run all tests and the build**

Run: `npm install && npm run build && npm test`
Expected: build succeeds with `packages/core/dist` and `packages/cli/dist` created; all tests PASS (core + 3 agent tests).

Run: `node packages/cli/dist/index.js audit --help`
Expected: the `audit` usage text listing `-i, --input <file>`, `--idp-metadata <file>`, `--json`.

- [ ] **Step 5: Commit**

```bash
git add -A packages/cli src package.json package-lock.json tsconfig.json
git commit -m "refactor: move CLI and agent loop into @sso-auditor/cli"
```

---

### Task 3: Remove the old layout and prove the packages install

**Files:**
- Delete: whatever remains of root `src/`, root `tests/`, root `dist/`
- Modify: `.gitignore` (ignore `packages/*/dist/`, `*.tsbuildinfo`), `README.md` (only the Quick Start / development commands and project-structure section, updated to the new paths; the full documentation rewrite is Phase 7)
- Create: `scripts/check-pack.sh`

**Interfaces:**
- Consumes: built packages from Tasks 1–2.
- Produces: `scripts/check-pack.sh`, reused by later phases and Phase 8 release.

- [ ] **Step 1: Remove leftovers and update ignore rules**

`git rm -r` any remaining root `src/` and `tests/`; delete root `dist/`. Add `packages/*/dist/` and `*.tsbuildinfo` to `.gitignore`, keeping the existing `fixtures/real/` rule and comment.

- [ ] **Step 2: Write `scripts/check-pack.sh`**

The script runs `npm run build`, `npm pack` for `packages/core` and `packages/cli` into a temporary directory, creates a fresh project in another temporary directory, installs both tarballs, then runs:
1. `npx sso-auditor --help` (expects exit 0 and the text `sso-auditor`)
2. `node --input-type=module -e 'import { TOOL_DEFINITIONS, executeTool } from "@sso-auditor/core"; if (TOOL_DEFINITIONS.length !== 10) process.exit(1); const r = await executeTool("lookup_error_code", { code: "AADSTS50105" }); if (!r.success) process.exit(1);'`
3. checks that `node_modules/@sso-auditor/core/dist/index.d.ts` exists and that neither tarball contains `src/` or `tests/` (`tar -tzf`).

It prints `PACK CHECK PASSED` and exits 0 only if all of those pass, and cleans up its temp directories in all cases (`trap`). Use `set -euo pipefail`.

- [ ] **Step 3: Run the pack check**

Run: `bash scripts/check-pack.sh`
Expected: last line `PACK CHECK PASSED`, exit 0.

- [ ] **Step 4: Full verification**

Run: `npm run build && npm test && git status --short`
Expected: build succeeds, all tests PASS, and `git status` shows only the intended changes (no `dist/` or `*.tsbuildinfo` files).

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "chore: remove pre-workspace layout and add package install check"
```
