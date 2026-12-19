# Privacy

This page says exactly what SSO Integration Agent does with the data you give it, for each way of using it. The behavior described here is implemented in `@sso-auditor/core` ([`masking/`](../packages/core/src/masking), [`artifacts/`](../packages/core/src/artifacts), [`session.ts`](../packages/core/src/session.ts)) and is shared by the MCP server and the CLI. Neither SSO Integration Agent package sends telemetry.

## Short version

- **Give files by absolute path, not by pasting.** A file read by path stays in the memory of the local process (the MCP server or the CLI run). Your AI app and its provider see only an `artifact_id`, the detected type, and masked results.
- **Masking is on by default.** It hides people (names, email local parts, user IDs, groups, roles, IP addresses, phone numbers) and keeps the structure you need to debug SSO (domains, entity IDs, URLs, tenant and client IDs, certificates, timestamps, error codes, attribute names).
- **Some things are always removed**, even with masking off: cookies, `Authorization` headers, passwords, client secrets, access/refresh/ID tokens and session tokens, signature values, and SAML `SessionIndex` values.
- **Pasted content has already left your machine.** If you paste a SAML response or token into the chat, your AI app sent it to its provider before any tool ran. The tools still mask what they return, and say so.
- **Screenshots are never masked.** Crop them to the error box.
- **Nothing is written to disk.** Stored artifacts live in memory and are gone when the process ends.

## Who receives what

SSO Integration Agent's own code makes no network calls: `@sso-auditor/core` and `@sso-auditor/mcp` have no network code, and the CLI's `audit` command talks only to the Anthropic API, and its `plan` and `verify` commands make no network calls.

| Mode | Process that reads your files | Data that leaves your machine | Recipient |
|---|---|---|---|
| MCP server, files given by path or `artifact_id` | `sso-auditor-mcp`, started by your AI app | Tool results (masked), plus whatever you type into the chat. The file path you give appears in the conversation and in `load_artifact` / `extract_from_har` results. | Your AI app, which sends the conversation to its model provider (for example Anthropic for Claude apps, OpenAI for Codex, Google for Gemini CLI; Cursor and GitHub Copilot route to the model you choose) |
| MCP server, content pasted into the chat | Your AI app has the content before the tool runs | The pasted content itself, plus tool results (masked) | Same as above |
| CLI (`sso-auditor audit`) | The CLI process | Artifact ids, detected types and masked summaries in the first message; masked tool results; the audit method (system prompt) and tool definitions; the `--issuer` / `--audience` values as given; the `--image` screenshot if given | Anthropic, through the Messages API (`api.anthropic.com` unless you set `ANTHROPIC_BASE_URL`, which the Anthropic SDK reads). Requests use server-side fallbacks, so Anthropic may run a request on another Claude model. |
| CLI with `--no-mask` | The CLI process | As above, with people-masking off (always-removed values are still removed) | Anthropic |
| CLI (`sso-auditor plan`, `sso-auditor verify`) | The CLI process | Nothing: these commands make no network calls and print to your terminal only | Nobody |

The CLI does not put local file paths or file names in its messages: artifacts are labelled by role ("main artifact", "IdP metadata", "SP metadata", "HAR capture"), and the `path` field is removed from the local `load_artifact` / `extract_from_har` results before they go into the first message. The model can still call `load_artifact` or `extract_from_har` itself with a path it chooses; the CLI then reads that file locally under the same path rules (below) and the model sees only the masked result.

## What is masked, kept and removed

Masking is applied inside core to every tool result, in two passes: each tool masks the fields it knows (for example, it knows which field is a NameID), then a safety-net pass runs over the whole result before it is returned (always-removed keys, email/IP/phone patterns, and every raw value the session has masked so far, wherever it appears).

### Masked (people)

| What | How it appears | Example |
|---|---|---|
| Email addresses, and email-shaped UPNs and NameIDs | first character of the local part, `***@`, the domain | `Jane.Doe@contoso.com` → `J***@contoso.com` |
| User identifiers: non-email NameIDs, `sub`, `oid`, `uid`, `puid`, and attributes such as `nameidentifier`, `objectidentifier`, `employeeid`, `samaccountname`, `onpremsid` | `user_<8 hex>` | `00u1abcd` → `user_3f9a01c2` |
| Personal names: `name`, `given_name`, `family_name`, `nickname`, `middle_name`; SAML attributes such as `givenname`, `surname`, `firstName`, `lastName`, `displayName`, `cn`, `sn`, `manager` (and their OIDs) | `person_<8 hex>` | |
| Groups (`groups`, attributes whose name contains `group` or `memberof`) | `group_<8 hex>` | |
| Roles (`roles`, `role`, attributes whose name contains `role`) | `role_<8 hex>` | |
| IP addresses (IPv4 and IPv6 in text, `ipaddr` claims) | `ip_<8 hex>` | |
| Phone numbers (`+` followed by 8–15 digits in text, phone/mobile attributes) | `phone_<8 hex>` | |
| SAML attribute values whose attribute name is not recognised | `value_<8 hex>` | |
| One-line text that is not a recognised error code (see below) | not shown; only its length | |

The `<8 hex>` part is an HMAC-SHA256 of the value, keyed with a random salt created when the MCP server or CLI run starts. Within one session the same value always gets the same token, so "the same group appears in both places" still reads correctly; across sessions the tokens differ, and they can't be reversed by hashing a list of common names.

Values masked earlier in a session are also replaced wherever they show up later in free text (for example inside an error message), as long as they are at least 3 characters long. The exception is `value_` tokens (unrecognised SAML attribute values): they are not replaced elsewhere, because such a value can equal structure that is kept, such as an issuer URL.

SAML attributes and JWT claims are handled differently when the name is not recognised: an unrecognised **SAML attribute** value is masked (`value_<8 hex>`), because attribute values are almost always about the person; an unrecognised **JWT claim** is kept as-is, apart from the pattern pass (emails, IPs, phone numbers) that runs on every string.

A one-line input (for example a pasted `--text` value, or a short file) is shown as-is only when the whole line is a catalog error code or alias, a vendor-format code (`AADSTS` plus 5 to 9 digits, Okta `E0000` plus 3 digits, `MSIS` plus 4 digits), a SAML 2.0 status URN, or a standard OAuth 2.0 / OIDC error code (such as `invalid_grant` or `interaction_required`). Anything else (such as `john_smith`, or an employee number like `E1234567`) is not shown. If the line has other text around a code, only the codes found in it (catalog, vendor-format, SAML status and standard OAuth codes) are listed, in `errorCodes`.

### Kept (structure)

Domains (including the domain part of masked emails), entity IDs, issuer and audience values, ACS / SSO / SLO URLs, tenant IDs, client and application IDs (`azp`, `appid`), certificates and their metadata, timestamps (`iat`, `exp`, `nbf`, `NotBefore`, `NotOnOrAfter`), error codes, attribute names (including OIDs such as `urn:oid:2.5.4.42`), NameID formats, and protocol claims (`iss`, `aud`, `tid`, `ver`, `scp`, `amr`, `acr`, `nonce`, `auth_time`, `at_hash`, `c_hash`, `idp`, `uti`). SAML attributes whose name contains `tenantid`, `identityprovider`, `authnmethodsreferences` or `authncontext` keep their values. URLs and URNs are not scanned for IP addresses or phone numbers, but email addresses inside them are masked.

### Always removed, even with masking off

The value is replaced by `[removed]` (the key stays, so the AI knows the item existed):

- Keys named `cookie`, `cookies`, `set-cookie`, `authorization`, `proxy-authorization`, `password`, `passwd`, `client_secret`, `access_token`, `refresh_token`, `id_token`, `session_token`, `sessionid`, `session_id`, `sid`, `signature`, `signaturevalue`, `rawtoken` (matched ignoring case, `-` and `_`).
- JWT signatures and the raw token (`decode_jwt` returns header and claims only).
- `SignatureValue` element content and `SessionIndex` attribute values in SAML XML returned by `decode_saml_assertion`.

### Checks that need the real values

Some comparisons only work on exact values: NameID against the expected user, letter-case or whitespace differences, which attribute feeds the NameID, and group claim values against the groups the app expects. The `check_identity_values` tool runs these on the raw data inside the local store and returns a verdict (for example "differs only by letter case" or "group is missing"), never the values. It also accepts masked tokens the AI saw earlier and resolves them locally.

## Modes in detail

### MCP server: files by path or artifact id

1. The AI calls `load_artifact` (or a parse tool, or `extract_from_har`) with an absolute path.
2. The server reads the file on your machine, detects its type, stores it in memory under an id like `art_1a2b3c4d`, and returns the id, type, size, the path, and a masked summary.
3. Later calls pass the `artifact_id`; checks run on the raw content in the store; results are masked.

Artifact ids last as long as the server process. After the app restarts the server, an old id returns an error telling the AI to load the file again by absolute path.

### MCP server: pasted content

Every tool that takes a file, except `load_artifact` and `extract_from_har`, also accepts pasted content (`xml`, `base64`, `token`, `content`). This works, but the content was already in the conversation, so your AI provider has it. The result includes a `privacyNote` saying so and pointing to `load_artifact`. Results are still masked.

### MCP server: masking off

Start the server with the environment variable `SSO_AUDITOR_MASK` set to `off`, `false`, `0` or `no` (any case). People-masking is then off for every tool result: real names, emails, user IDs, groups, IPs and phone numbers go to your AI provider. Always-removed values are still removed. Use this only with synthetic data or when your organisation allows sending this data to the provider.

### CLI

`sso-auditor audit` loads every file you give it (`-i`, `--idp-metadata`, `--sp-metadata`, `--har`) and any `--text` value into a local session before the first request, and sends Claude only the ids, detected types and masked summaries. The final report is printed in your terminal with real values: the CLI unmasks it locally from the session. The JSON from `--json` is unmasked the same way. `SSO_AUDITOR_MASK` is ignored by the CLI; its opt-out is `--no-mask`, which prints a warning to stderr.

`sso-auditor plan` and `sso-auditor verify` never call a model or the network. They read the files you name, run the same checks as the `plan_integration` and `verify_integration` tools, and print real values (no masking, since nothing leaves the machine). Keep their output out of tickets if the files hold personal data: a `verify` run on a SAML response from a real user prints that response's issuer, audience and NameID format, not the NameID itself.

### CLI with `--no-mask`

People-masking is off for the first message and every tool result. Always-removed values are still removed.

### Screenshots

- **AI apps:** the image goes to your provider as part of the conversation; SSO Integration Agent never sees it. The AI reads it and calls `triage_error` with the facts it read. The audit method sent to the app tells the AI to suggest cropping.
- **CLI `--image`:** the file is sent to Anthropic as-is, with a warning on stderr. Only PNG, JPEG, GIF and WebP are accepted (detected from the file's bytes, not its extension), up to 3.75 MB (5 MB once base64-encoded, the API's per-image limit).

There is no masking inside images. Crop to the error box so names, emails and tenant details stay out.

### HAR files

`extract_from_har` reads the HAR locally and returns only the sign-in parts:

- **Returned (masked):** SAML responses and requests (stored as artifacts, summarized), JWT-shaped ID and access tokens (stored, summarized), OAuth error codes, the presence of an authorization code, and IdP error pages (URL, status and the error codes found: catalog codes and vendor-format codes). URLs keep scheme, host and path; query and fragment values are replaced by `***` except `client_id`, `response_type`, `response_mode`, `scope`, `prompt`, `redirect_uri`, `error`, `SigAlg`, `wa`, `wtrealm`. Path segments holding an email, a JWT, an Okta user id or a long opaque value are masked too.
- **Never returned:** cookies, `Authorization` and all other headers, requests unrelated to sign-in, response bodies, OAuth `error_description` text (it can name the user; only catalog and vendor-format codes found in it, and catalog entries matched from its wording, are returned), authorization codes, opaque and refresh tokens, PKCE code verifiers, and client secrets. These are not stored either; their presence is reported only.
- **Not stored:** the HAR itself, when read by path. Only the extracted items are stored.

This holds with masking off too.

## Path rules

These apply to every file read by the tools, in both the MCP server and the CLI (the CLI turns relative paths into absolute ones first, from your current directory). The one exception is the CLI's `--image` screenshot, which the CLI reads directly: it must be a PNG, JPEG, GIF or WebP file, but `SSO_AUDITOR_ALLOWED_DIRS` and the other rules below don't apply to it.

- **Absolute paths only.** Desktop apps often start servers with the working directory `/`, so a relative path would be ambiguous. Relative and `~` paths are refused.
- **MCP roots.** If your AI app supports MCP roots (it tells the server which folders you've shared), reads are limited to those folders. Until the app sends its roots list, every read is refused. If the app declares roots support but shares no folders, every read is refused. If the app does not support roots, there is no roots restriction. The server follows `roots/list_changed` notifications. Apps send roots as `file://` URIs; other URIs are ignored, so an app that shares only non-file roots gets every read refused.
- **`SSO_AUDITOR_ALLOWED_DIRS`** restricts reads further, in both the MCP server and the CLI (not the CLI's `--image`). Set it to one or more absolute directories separated by `:` (macOS/Linux) or `;` (Windows). Reads outside them are refused. If any entry is not absolute, every read is refused. An empty value means unset.
- **Symlinks are resolved** before the checks, so a link inside an allowed folder that points outside it is refused.
- **Files outside the allowed folders reveal nothing**, not even whether they exist.
- **Errors never echo file content**: only the path and a reason (for example `file not found`, `outside SSO_AUDITOR_ALLOWED_DIRS`).
- **Text only.** Files containing a NUL byte are refused as binary.

## Limits

| Limit | Value |
|---|---|
| File read by path (`load_artifact`, parse tools, CLI `-i` / metadata) | 10 MB |
| Content pasted into a tool call (MCP) | 10 MB (the CLI's `--text` has no size check) |
| HAR read by path (`extract_from_har`, CLI `--har`, or a CLI `-i` file ending in `.har` or starting with `{"log":`) | 100 MB |
| HAR loaded with `load_artifact` and passed by `artifact_id` | 10 MB (the normal file limit) |
| Each decoded SAML message in a HAR | 1 MB |
| Items extracted per HAR | 200 items or 50 MB of stored values (`truncated: true` beyond) |
| CLI `--image` | 3.75 MB file (5 MB base64) |

## What is not protected

- Anything you type or paste into the chat yourself.
- Screenshots.
- File paths you give the AI. If a path contains your user name (for example `/Users/jane/...`), the AI sees it in the conversation, and the MCP server returns the path in `load_artifact` / `extract_from_har` results.
- Values you pass to tools as expected values (`expectedUser`, `expectedGroups`, `--issuer`, `--audience`): the AI already has them because it wrote the call, or you typed them.
- Personal data in places masking doesn't recognise, such as a person's name inside a free-text SAML `StatusMessage` that is not an email, IP, phone number or a value masked elsewhere in the session. Masking is pattern- and field-based, not a guarantee. Review what you share when the data is sensitive.
