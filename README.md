# SSO Auditor Agent

An AI agent that diagnoses SSO authentication failures by analyzing SAML assertions, JWTs, IdP/SP metadata, and error codes. Built with the **Anthropic Claude API** using multi-step tool-use — not a chatbot, but a reasoning agent that decides what to inspect next based on what it finds.

**Built as a portfolio piece demonstrating:**
- Agentic LLM architecture with parallel tool-use
- Domain-specific tooling (SAML 2.0, OIDC, SCIM)
- Production-quality TypeScript with strict typing
- Real-world enterprise identity management workflows

---

## What it does

Paste in a broken SSO artifact — SAML assertion, JWT, metadata XML, or an error code — and the agent:

1. **Detects** the input type automatically
2. **Calls tools** to parse, decode, and validate the artifact
3. **Reasons** about what it finds, deciding what to investigate next
4. **Cross-references** IdP and SP metadata when provided
5. **Outputs** a structured report with severity-ranked issues and specific fix steps

### Issues it detects

| Category | Examples |
|---|---|
| **Audience mismatch** | SP entity ID ≠ assertion `<Audience>` (trailing slash, wrong env URL) |
| **Clock skew / expiry** | Expired `NotOnOrAfter`, NTP drift between IdP and SP |
| **NameID format** | IdP sends `transient`, SP requires `emailAddress` or `persistent` |
| **Missing attributes** | Required `firstName`, `lastName`, `groups` absent from assertion |
| **Signature issues** | Unsigned assertion when SP requires signing, wrong cert on SP |
| **Metadata mismatches** | ACS URL mismatch, unsupported binding, no cert configured |
| **OIDC claim errors** | Expired JWT, wrong `iss`/`aud`, missing required claims |
| **Error codes** | AADSTS50105, AADSTS700016, SAML status URNs, Okta error codes |

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     CLI (commander)                         │
│         sso-auditor audit -i assertion.xml                  │
└─────────────────────┬───────────────────────────────────────┘
                      │
                      ▼
┌─────────────────────────────────────────────────────────────┐
│                    Agent Loop (agent.ts)                     │
│                                                             │
│   ┌──────────────┐   tool calls    ┌──────────────────┐    │
│   │  Claude API  │ ◄─────────────► │  Tool Registry   │    │
│   │  (Opus 5.5)  │   tool results  │  (10 tools)      │    │
│   └──────────────┘                 └────────┬─────────┘    │
│         │                                   │               │
│    stop_reason=                             │               │
│    end_turn OR                    ┌─────────▼─────────┐    │
│    report generated               │  Parsers /        │    │
│         │                         │  Validators       │    │
│         ▼                         └───────────────────┘    │
│   ┌─────────────┐                                           │
│   │  Diagnosis  │                                           │
│   │  Report     │                                           │
│   └─────────────┘                                           │
└─────────────────────┬───────────────────────────────────────┘
                      │
                      ▼
┌─────────────────────────────────────────────────────────────┐
│              Formatter (chalk terminal output)               │
│   CRITICAL / HIGH / MEDIUM / LOW  +  remediation steps      │
└─────────────────────────────────────────────────────────────┘
```

### The 10 tools Claude can call

| Tool | Purpose |
|---|---|
| `decode_saml_assertion` | Base64 → XML (SAML HTTP-POST binding) |
| `parse_saml_response` | Full SAML parse: status, NameID, conditions, attributes, signature |
| `validate_saml_conditions` | Clock skew / expiry analysis with recommendations |
| `parse_idp_metadata` | Extract IdP endpoints, certs, NameID formats |
| `parse_sp_metadata` | Extract ACS URL, required attributes, signature requirements |
| `compare_metadata` | Cross-reference assertion data against both metadata docs |
| `decode_jwt` | Decode JWT header + payload, check expiry |
| `validate_oidc_claims` | Validate `iss`, `aud`, `exp`, `nbf`, `sub` |
| `lookup_error_code` | Explain AADSTS/Okta/SAML error codes with remediation |
| `generate_diagnosis_report` | Produce final structured report (signals agent completion) |

The LLM decides which tools to call, in what order, and in parallel — the logic is not hardcoded.

---

## Quick start

### Prerequisites

- Node.js 20+
- An [Anthropic API key](https://console.anthropic.com) (free tier or pay-as-you-go)

### Setup

```bash
git clone https://github.com/andresbeltre/sso-auditor-agent
cd sso-auditor-agent
npm install
cp .env.example .env
# Edit .env and add your ANTHROPIC_API_KEY
```

### Build and test

```bash
npm run build   # tsc -b, emits packages/*/dist
npm test        # vitest across all packages
bash scripts/check-pack.sh   # pack + install check (no API calls)
```

### Run the demos

Each `demo:*` script runs `tsc -b` first, because the CLI source imports
`@sso-auditor/core` from its built `packages/core/dist` (not committed). The
demos call the Anthropic API, so they need `ANTHROPIC_API_KEY` in `.env`.

```bash
# Broken SAML with metadata cross-reference (most impressive demo)
npm run demo:broken

# Expired SAML assertion
npm run demo:expired

# Azure AD error code
npm run demo:error
```

### Audit your own artifacts

Run `npm run build` once first (and again after changing `packages/core`), so
`@sso-auditor/core` resolves to an up-to-date `packages/core/dist`.

```bash
# SAML assertion from a failed SSO login (paste the base64 from browser devtools)
npx tsx packages/cli/src/index.ts audit --text "PHNhbWxwOlJlc3BvbnNl..."

# SAML XML file + metadata for full diagnosis
npx tsx packages/cli/src/index.ts audit \
  -i path/to/saml-response.xml \
  --idp-metadata path/to/idp-metadata.xml \
  --sp-metadata path/to/sp-metadata.xml

# OIDC token
npx tsx packages/cli/src/index.ts audit --text "eyJhbGciOiJSUzI1NiIs..."

# Azure AD error code
npx tsx packages/cli/src/index.ts audit --text "AADSTS50105"

# Output as JSON (for scripting)
npx tsx packages/cli/src/index.ts audit -i assertion.xml --json
```

---

## Example output

Against `fixtures/saml-response-broken.xml` (with IdP + SP metadata):

```
  SSO Auditor Agent
  Detected: saml response xml

  ✓ parse_saml_response
  ✓ validate_saml_conditions
  ✓ parse_idp_metadata
  ✓ parse_sp_metadata
  ✓ compare_metadata
  ✓ generate_diagnosis_report

  SSO AUDITOR — DIAGNOSIS REPORT
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Protocol:  SAML

  Summary:
    The assertion has three configuration errors preventing
    authentication: a mismatched audience, the wrong NameID
    format, and missing required user attributes.
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  3 ISSUES FOUND   CRITICAL ×1   HIGH ×1   MEDIUM ×1
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  ✖  CRITICAL  Assertion audience mismatch
    SP entity ID "https://my-app.example.com" not found in
    assertion audiences: ["https://staging.my-app.example.com"]
    Affects:  IdP
    Fix:
      1. In Okta: Applications → [App] → SAML Settings →
         Audience URI (SP Entity ID)
      2. Set to exactly: https://my-app.example.com
      3. Check for trailing slashes — entity IDs are exact-match

  ●  [HIGH]  NameID format incompatible with SP
    Assertion sends transient NameID but SP requires
    emailAddress or persistent (from SP metadata).
    Affects:  IdP
    Fix:
      1. In Okta: Applications → [App] → SAML Settings →
         Name ID Format → set to EmailAddress
      2. Verify the attribute mapped to NameID is the user's email

  ◐  [MEDIUM]  Missing required user attributes
    SP metadata declares firstName, lastName, groups as required
    but assertion only contains email.
    Affects:  Config
    Fix:
      1. In Okta: Applications → [App] → Attribute Statements
      2. Add mappings: firstName → user.firstName,
         lastName → user.lastName, groups → appuser.groups

  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Tools used: parse_saml_response → validate_saml_conditions
              → parse_idp_metadata → parse_sp_metadata
              → compare_metadata → generate_diagnosis_report
  Iterations: 3
```

---

## Project structure

```
sso-auditor-agent/
├── packages/
│   ├── core/                  # @sso-auditor/core: library, no LLM calls
│   │   ├── src/
│   │   │   ├── index.ts       # Public exports (TOOL_DEFINITIONS, executeTool, ...)
│   │   │   ├── method.ts      # AUDIT_METHOD: shared analysis methodology
│   │   │   ├── types.ts       # Shared types
│   │   │   ├── tools/         # Tool registry + SAML/OIDC/metadata/report handlers
│   │   │   ├── parsers/       # detect, saml, jwt, metadata (pure, testable)
│   │   │   └── validators/    # time.ts, error-codes.ts
│   │   └── tests/             # Unit tests, zero LLM calls
│   │
│   └── cli/                   # @sso-auditor/cli: `sso-auditor` command
│       ├── src/
│       │   ├── index.ts       # Entry point + commander CLI
│       │   ├── agent/         # Agentic loop (Claude <-> tools)
│       │   └── output/        # Chalk terminal output + JSON mode
│       └── tests/
│
├── fixtures/                  # Realistic test artifacts
│   ├── saml-response-valid.xml
│   ├── saml-response-expired.xml
│   ├── saml-response-broken.xml   # Multi-issue: audience + NameID + attrs
│   ├── idp-metadata.xml           # Okta-style
│   └── sp-metadata.xml            # Enterprise SP with required attributes
│
└── scripts/
    └── check-pack.sh          # Packs both packages and verifies a clean install
```

---

## Tech stack

| | Library | Why |
|---|---|---|
| **LLM** | `@anthropic-ai/sdk` | Best tool-use support, claude-opus-5-5 |
| **XML parsing** | `fast-xml-parser` | Namespace-aware, handles SAML XML structure |
| **JWT** | Node built-ins | base64url decode of header and payload, no signature verification |
| **CLI** | `commander` + `chalk` | Standard Node.js CLI tools |
| **Tests** | `vitest` | Fast, ESM-native, TypeScript without config |
| **Runtime** | `tsx` | Run TypeScript directly during development |

---

## Configuration

```env
# .env
ANTHROPIC_API_KEY=sk-ant-...          # Required
ANTHROPIC_MODEL=claude-opus-5-5       # Optional, default: claude-opus-5-5
ANTHROPIC_EFFORT=medium               # Optional: low | medium | high | xhigh | max
AGENT_MAX_ITERATIONS=10               # Optional, default: 10
```

---

## Extending

### Add a new tool

1. Write a handler function in the relevant `src/tools/*.ts` file
2. Add the tool definition (JSON schema) to `TOOL_DEFINITIONS` in `src/tools/registry.ts`
3. Add the handler to the `HANDLERS` map in `src/tools/registry.ts`
4. The agent will automatically be able to call it — no other changes needed

### Add a new error code

Edit `src/validators/error-codes.ts` — the lookup table is plain TypeScript objects.

### Swap the LLM

The agent loop in `src/agent/agent.ts` uses the standard Anthropic messages API. Swapping to a different provider means replacing the `client.messages.create` call and reformatting the tool schema — the parsers, validators, and tools are completely provider-agnostic.

---

## License

MIT
