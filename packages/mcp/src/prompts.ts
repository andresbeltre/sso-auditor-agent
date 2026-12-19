import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";
import type { GetPromptResult, PromptArgument } from "@modelcontextprotocol/sdk/types.js";
import { TOOL_DEFINITIONS } from "@sso-auditor/core";

export interface PromptSpec {
  name: string;
  title: string;
  description: string;
  arguments: PromptArgument[];
}

export const PROMPTS: readonly PromptSpec[] = [
  {
    name: "triage_screenshot",
    title: "Triage an SSO error screenshot",
    description:
      "Read an SSO error screenshot, identify the likely cause and which side fixes it, and give exact fix steps.",
    arguments: [
      {
        name: "details",
        description: "What the screenshot or user report shows (optional).",
        required: false,
      },
    ],
  },
  {
    name: "audit_files",
    title: "Audit SSO files",
    description:
      "Audit SAML/OIDC artifacts (assertions, metadata, tokens) from local files and produce a diagnosis report.",
    arguments: [
      {
        name: "paths",
        description: "Absolute file paths, separated by commas or newlines.",
        required: true,
      },
      { name: "context", description: "What is failing and for whom (optional).", required: false },
    ],
  },
  {
    name: "next_evidence",
    title: "Choose the next evidence to collect",
    description: "Name the single most useful next artifact to collect and explain how to capture it.",
    arguments: [
      { name: "situation", description: "What is known or failing so far (optional).", required: false },
      {
        name: "idp",
        description: "Identity provider in use, e.g. Entra ID, Okta, ADFS, Google Workspace (optional).",
        required: false,
      },
    ],
  },
  {
    name: "plan_integration",
    title: "Plan a new SSO integration",
    description:
      "Write the step-by-step setup for connecting an app to an identity provider (SAML or OIDC), check the app's values first, and list what to hand back to the app.",
    arguments: [
      { name: "idp", description: "Identity provider: Entra ID, Okta or Google Workspace.", required: true },
      { name: "protocol", description: "saml or oidc.", required: true },
      {
        name: "app",
        description: "What you know about the app: name, SP metadata path, entity ID, ACS URL, NameID format, redirect URIs (optional).",
        required: false,
      },
    ],
  },
  {
    name: "verify_integration",
    title: "Verify an SSO integration",
    description:
      "Check an integration before or after the first sign-in: metadata or discovery, then the SAML response or ID token from a test sign-in.",
    arguments: [
      { name: "protocol", description: "saml or oidc.", required: true },
      {
        name: "paths",
        description: "Absolute paths: IdP/SP metadata, discovery JSON, SAML response or ID token, separated by commas or newlines.",
        required: true,
      },
      { name: "context", description: "The app's values (entity ID, ACS URL, client ID, issuer) and the IdP (optional).", required: false },
    ],
  },
];

const DEFAULT_TOOLS: ReadonlySet<string> = new Set(TOOL_DEFINITIONS.map((t) => t.name));

function section(title: string, ...lines: string[]): string {
  return `${title}\n${lines.join("\n")}`;
}

function userMessage(sections: string[]): GetPromptResult {
  return {
    messages: [{ role: "user", content: { type: "text", text: sections.join("\n\n") } }],
  };
}

function trimArgs(args: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(args)) {
    if (typeof value !== "string") continue;
    const trimmed = value.trim();
    if (trimmed.length > 0) out[key] = trimmed;
  }
  return out;
}

function splitPaths(raw: string): string[] {
  return raw
    .split(/[\n,]/)
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
}

function triage(args: Record<string, string>, tools: ReadonlySet<string>): GetPromptResult {
  const lookup = tools.has("triage_error")
    ? "Call `triage_error` with the error text and any identifiers you read."
    : "Call `lookup_error_code` with the error code.";
  const sections = [
    "You are helping an IT or identity administrator diagnose a single-sign-on (SSO) failure from a screenshot.",
    section(
      "1. Read the screenshot",
      "Extract, where visible: error code, error message, identity provider (IdP), URL or host, correlation or request ID, and timestamp.",
      "Screenshots are not masked. If the user has not shared one yet, suggest they crop it to the error box so tenant names, user names and other details stay out.",
    ),
    section("2. Look up the error", lookup),
  ];
  if (args.details) sections.splice(1, 0, section("Details from the user", args.details));
  sections.push(
    section(
      "3. Report",
      "- Likely causes, most probable first.",
      "- Which side fixes it: the IdP, the SP/app, or user access (assignment, group, licence).",
      "- Exact fix steps, naming the admin console and its menu path. If you are not sure of a menu path, say so rather than guessing.",
      "- Whether this is solvable now. If not, say what evidence to collect next.",
    ),
  );
  return userMessage(sections);
}

function audit(args: Record<string, string>, tools: ReadonlySet<string>): GetPromptResult {
  const paths = splitPaths(args.paths ?? "");
  if (paths.length === 0) {
    throw new McpError(ErrorCode.InvalidParams, "Argument paths contains no file paths");
  }
  const handling = tools.has("load_artifact")
    ? "For each path, call `load_artifact` and pass the returned artifact ids to the analysis tools. File contents stay out of the conversation."
    : [
        "Before reading anything, tell the user that reading these files sends their contents to the AI provider unmasked, and ask them to confirm. Read the files only after the user confirms, or use redacted copies they supply instead.",
        "Once confirmed, for each path read the file, detect its type first (SAML response or assertion, IdP or SP metadata, JWT), then pass the content to the matching tool.",
      ].join("\n");
  const sections = [
    "You are auditing SSO artifacts for an IT or identity administrator.",
    section("Files to audit", ...paths.map((p) => `- ${p}`)),
  ];
  if (args.context) sections.push(section("Context from the user", args.context));
  sections.push(
    section("How to load them", handling),
    section(
      "Method",
      "Follow the audit method in the server instructions. Report findings with evidence, say which side fixes each issue (IdP, SP/app, or user access), and finish by calling `generate_diagnosis_report`.",
    ),
  );
  return userMessage(sections);
}

function evidence(args: Record<string, string>, tools: ReadonlySet<string>): GetPromptResult {
  const sections = ["You are helping an IT or identity administrator decide what to capture next to diagnose an SSO failure."];
  const known: string[] = [];
  if (args.situation) known.push(`Situation: ${args.situation}`);
  if (args.idp) known.push(`IdP: ${args.idp}`);
  if (known.length > 0) sections.push(section("What is known", ...known));
  sections.push(
    section(
      "Choose",
      "Name exactly one next artifact to collect: the one most likely to settle the open question. Explain why in one sentence.",
    ),
  );
  if (tools.has("collect_evidence_instructions")) {
    sections.push(
      section("Instructions", "Call `collect_evidence_instructions` for the chosen artifact and relay its steps."),
    );
  }
  sections.push(
    section(
      "Give step-by-step capture instructions",
      "- SAML or OIDC browser flow: SAML-tracer, or a HAR export from the browser dev tools (Network tab, preserve log, reproduce, export).",
      "- IdP side: Entra sign-in logs, Okta System Log, ADFS event log, or the Google Workspace audit log, filtered to the user and time of the failure.",
    ),
    section(
      "Privacy",
      tools.has("load_artifact")
        ? "HAR and SAML captures contain personal data and tokens. Ask the user to provide them by file path, not pasted into the chat, and to share only the failing request where possible."
        : "HAR and SAML captures contain personal data and tokens, and anything shared here reaches the AI provider. Ask the user to share only the failing request, with cookies, session tokens and Authorization headers removed.",
    ),
  );
  return userMessage(sections);
}

function plan(args: Record<string, string>, tools: ReadonlySet<string>): GetPromptResult {
  const sections = [
    "You are helping an IT or identity administrator set up single sign-on between an app and an identity provider.",
    section("Integration", `IdP: ${args.idp}`, `Protocol: ${args.protocol}`),
  ];
  if (args.app) sections.push(section("What the user knows about the app", args.app));
  sections.push(
    section(
      "1. Collect the app's values",
      "SAML: SP entity ID, ACS URL, NameID format, attributes; best taken from the app's SP metadata by absolute path. OIDC: redirect URIs and client type (web, spa, native).",
      "Ask for anything missing. Never invent an entity ID, URL or NameID format.",
    ),
    section(
      "2. Plan",
      tools.has("plan_integration")
        ? "Call `plan_integration` with the IdP (entra, okta or google), the protocol and the values (or `sp_metadata_path`). Resolve preflight errors first, then give the steps in order with their menu paths and field names, flag any step whose path is unconfirmed, and list the handoff values. Secrets go straight into the app's secret store, never into chat."
        : "Write the steps from the IdP's own documentation, citing the page for each step. Say plainly when you are not sure of a menu path.",
    ),
    section(
      "3. Verify",
      tools.has("verify_integration")
        ? "Tell the user to export the IdP metadata (SAML) or save the discovery document (OIDC), and run `verify_integration` with it before the first sign-in; then again with the SAML response or ID token from a test sign-in."
        : "Tell the user how to test the sign-in with an assigned test user, and what to capture if it fails.",
    ),
  );
  return userMessage(sections);
}

function verify(args: Record<string, string>, tools: ReadonlySet<string>): GetPromptResult {
  const paths = splitPaths(args.paths ?? "");
  if (paths.length === 0) {
    throw new McpError(ErrorCode.InvalidParams, "Argument paths contains no file paths");
  }
  const sections = [
    "You are checking that a single sign-on integration is set up correctly.",
    section("Protocol", args.protocol ?? ""),
    section("Files", ...paths.map((p) => `- ${p}`)),
  ];
  if (args.context) sections.push(section("Context from the user", args.context));
  sections.push(
    section(
      "How",
      tools.has("verify_integration")
        ? "Work out which file is which (IdP metadata, SP metadata, SAML response, discovery JSON, ID token); `load_artifact` tells you a file's type. Then call `verify_integration` once with every file in its matching *_path field and the app's values. Ask for the app's values (entity ID and ACS URL, or client ID and issuer) if the context doesn't give them."
        : "Before reading anything, tell the user that reading these files sends their contents to the AI provider unmasked, and ask them to confirm.",
      "Report the verdict, then each fail and warn with who fixes it and how. For a pre-login check, end with what to capture at the test sign-in.",
    ),
  );
  return userMessage(sections);
}

export function renderPrompt(
  name: string,
  args: Record<string, string> | undefined,
  availableTools: ReadonlySet<string> = DEFAULT_TOOLS,
): GetPromptResult {
  const spec = PROMPTS.find((p) => p.name === name);
  if (!spec) throw new McpError(ErrorCode.InvalidParams, `Unknown prompt: ${name}`);
  const values = trimArgs(args ?? {});
  for (const arg of spec.arguments) {
    if (arg.required && !values[arg.name]) {
      throw new McpError(ErrorCode.InvalidParams, `Missing required argument: ${arg.name}`);
    }
  }
  switch (name) {
    case "triage_screenshot":
      return triage(values, availableTools);
    case "audit_files":
      return audit(values, availableTools);
    case "next_evidence":
      return evidence(values, availableTools);
    case "plan_integration":
      return plan(values, availableTools);
    case "verify_integration":
      return verify(values, availableTools);
    default:
      throw new McpError(ErrorCode.InvalidParams, `Unknown prompt: ${name}`);
  }
}
