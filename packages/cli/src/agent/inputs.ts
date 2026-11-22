import { closeSync, openSync, readFileSync, readSync, statSync } from "node:fs";
import path from "node:path";
import type Anthropic from "@anthropic-ai/sdk";
import {
  executeTool,
  extractErrorCodes,
  looksLikeHar,
  summarizeArtifact,
  type AuditSession,
  type InputType,
} from "@sso-auditor/core";

// Everything in this file runs locally, before the first request. Raw artifact
// content goes into the session's store; only ids, detected types and masked
// summaries go into the message for Claude.

export interface InputOptions {
  input?: string;
  text?: string;
  idpMetadata?: string;
  spMetadata?: string;
  har?: string;
  image?: string;
  issuer?: string;
  audience?: string;
}

export type ArtifactRole = "main" | "idp_metadata" | "sp_metadata";

export interface PreparedArtifact {
  id: string;
  type: InputType;
  role: ArtifactRole;
  origin: "file" | "pasted";
  summary: unknown;
}

export type ImageMediaType = "image/png" | "image/jpeg" | "image/gif" | "image/webp";

export interface PreparedImage {
  mediaType: ImageMediaType;
  /** Base64 file content. */
  data: string;
  bytes: number;
}

export interface PreparedInput {
  session: AuditSession;
  artifacts: PreparedArtifact[];
  /** Masked extract_from_har results (local paths removed), one per HAR capture. */
  har: unknown[];
  image?: PreparedImage;
  expectedIssuer?: string;
  expectedAudience?: string;
  /** Non-fatal problems to show the user (never sent to Claude). */
  warnings: string[];
}

/** A fatal input problem; the message is safe to print in the user's terminal. */
export class InputError extends Error {
  override name = "InputError";
}

/** The API's per-image limit is 5 MB of base64, i.e. 3.75 MB of file. */
export const MAX_IMAGE_BYTES = (5 * 1024 * 1024 * 3) / 4;

const ROLE_LABELS: Record<ArtifactRole, string> = {
  main: "main artifact",
  idp_metadata: "IdP metadata",
  sp_metadata: "SP metadata",
};

const TYPE_LABELS: Record<string, string> = {
  saml_assertion_b64: "Base64-encoded SAML assertion/response (HTTP-POST binding)",
  saml_response_xml: "SAML Response or Assertion XML",
  idp_metadata_xml: "IdP SAML Metadata XML",
  sp_metadata_xml: "SP SAML Metadata XML",
  jwt_token: "JWT token (OIDC access or ID token)",
  error_code: "SSO error code or message",
  unknown: "Unknown SSO artifact",
};

/** Drop local paths (they can contain user names) from data sent to Claude. */
function withoutPath(data: unknown): unknown {
  if (data === null || typeof data !== "object" || Array.isArray(data)) return data;
  const { path: _path, ...rest } = data as Record<string, unknown>;
  return rest;
}

function withErrorCodes(session: AuditSession, id: string, type: InputType, summary: unknown): unknown {
  if (type !== "error_code" && type !== "unknown") return summary;
  const content = session.getArtifact(id)?.content ?? "";
  const codes = extractErrorCodes(content);
  if (codes.length === 0) return summary;
  return { ...(summary as Record<string, unknown>), errorCodes: codes };
}

async function runHar(session: AuditSession, input: { path: string } | { artifact_id: string }): Promise<unknown> {
  const r = await executeTool("extract_from_har", input, { session });
  if (!r.success) throw new InputError(`Could not read the HAR capture: ${r.error}`);
  return withoutPath(r.data);
}

/** True when the file starts like a HAR document (`{"log":`), so HAR size limits apply. */
function startsLikeHar(abs: string): boolean {
  let fd: number | undefined;
  try {
    fd = openSync(abs, "r");
    const buf = Buffer.alloc(256);
    const n = readSync(fd, buf, 0, buf.length, 0);
    return /^\uFEFF?\s*\{\s*"log"\s*:/.test(buf.subarray(0, n).toString("utf-8"));
  } catch {
    return false; // load_artifact reports the real problem
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/** Load one file into the store. Returns undefined when the file was a HAR (pushed to `har`). */
async function loadFile(
  session: AuditSession,
  file: string,
  role: ArtifactRole,
  har: unknown[],
): Promise<PreparedArtifact | undefined> {
  const abs = path.resolve(file);
  if (role === "main" && (abs.toLowerCase().endsWith(".har") || startsLikeHar(abs))) {
    har.push(await runHar(session, { path: abs }));
    return undefined;
  }
  const r = await executeTool("load_artifact", { path: abs }, { session });
  if (!r.success) throw new InputError(r.error);
  const data = r.data as { artifact_id: string; type: InputType; summary: unknown };
  const stored = session.getArtifact(data.artifact_id);
  if (role === "main" && stored && looksLikeHar(stored.content)) {
    har.push(await runHar(session, { artifact_id: data.artifact_id }));
    return undefined;
  }
  return {
    id: data.artifact_id,
    type: data.type,
    role,
    origin: "file",
    summary: withErrorCodes(session, data.artifact_id, data.type, data.summary),
  };
}

function addText(session: AuditSession, text: string): PreparedArtifact {
  const a = session.addArtifact(text, { origin: "pasted" });
  let summary: unknown;
  try {
    summary = session.masker.deep(summarizeArtifact(a, session.masker));
  } catch {
    summary = { note: "Could not summarize this input; pass artifact_id to a parse tool." };
  }
  return { id: a.id, type: a.type, role: "main", origin: "pasted", summary: withErrorCodes(session, a.id, a.type, summary) };
}

function sniffImage(buf: Buffer): ImageMediaType | undefined {
  if (buf.length >= 8 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) {
    return "image/png";
  }
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return "image/jpeg";
  const head = buf.subarray(0, 12).toString("latin1");
  if (head.startsWith("GIF87a") || head.startsWith("GIF89a")) return "image/gif";
  if (head.startsWith("RIFF") && head.slice(8, 12) === "WEBP") return "image/webp";
  return undefined;
}

/** Read a screenshot for `--image`. Throws InputError for anything we can't send. */
export function readImage(file: string): PreparedImage {
  const abs = path.resolve(file);
  let size: number;
  try {
    const st = statSync(abs);
    if (!st.isFile()) throw new InputError(`Cannot read image "${abs}": not a regular file`);
    size = st.size;
  } catch (err) {
    if (err instanceof InputError) throw err;
    const code = (err as NodeJS.ErrnoException).code;
    throw new InputError(`Cannot read image "${abs}": ${code === "ENOENT" ? "file not found" : "cannot be read"}`);
  }
  if (size > MAX_IMAGE_BYTES) {
    throw new InputError(
      `Image "${abs}" is ${(size / (1024 * 1024)).toFixed(1)} MB; the limit is 3.75 MB (5 MB once encoded). Crop it to the error box.`,
    );
  }
  let buf: Buffer;
  try {
    buf = readFileSync(abs);
  } catch {
    throw new InputError(`Cannot read image "${abs}": cannot be read`);
  }
  const mediaType = sniffImage(buf);
  if (!mediaType) throw new InputError(`Image "${abs}" is not a PNG, JPEG, GIF or WebP file`);
  return { mediaType, data: buf.toString("base64"), bytes: buf.length };
}

/**
 * Do all local work for a run: load files and `--text` into the session's store,
 * extract HAR captures and read the screenshot. Throws InputError for fatal
 * problems (main input, HAR, image); metadata problems become warnings.
 */
export async function prepareInputs(session: AuditSession, opts: InputOptions): Promise<PreparedInput> {
  const prepared: PreparedInput = { session, artifacts: [], har: [], warnings: [] };

  const text = opts.text?.trim();
  if (!opts.input && !text && !opts.har && !opts.image) {
    throw new InputError("provide --input <file>, --text <artifact>, --har <file> or --image <file>");
  }

  if (opts.input) {
    if (text) prepared.warnings.push("Both --input and --text were given; using --input and ignoring --text.");
    const a = await loadFile(session, opts.input, "main", prepared.har);
    if (a) prepared.artifacts.push(a);
  } else if (text) {
    prepared.artifacts.push(addText(session, text));
  }

  for (const [file, role, label] of [
    [opts.idpMetadata, "idp_metadata", "IdP metadata"],
    [opts.spMetadata, "sp_metadata", "SP metadata"],
  ] as const) {
    if (!file) continue;
    try {
      const a = await loadFile(session, file, role, prepared.har);
      if (a) prepared.artifacts.push(a);
    } catch (err) {
      if (!(err instanceof InputError)) throw err;
      prepared.warnings.push(`Could not load ${label} file: ${err.message}`);
    }
  }

  if (opts.har) prepared.har.push(await runHar(session, { path: path.resolve(opts.har) }));
  if (opts.image) prepared.image = readImage(opts.image);

  // Issuer and audience values are a kept class (spec "Masking"), and tools compare
  // them with raw claims, so they are sent as given.
  if (opts.issuer) prepared.expectedIssuer = opts.issuer;
  if (opts.audience) prepared.expectedAudience = opts.audience;
  return prepared;
}

/** The first user message: [image?, text]. Contains no raw artifact content. */
export function buildUserContent(p: PreparedInput): Anthropic.Beta.BetaContentBlockParam[] {
  const lines: string[] = [
    "Please audit the following SSO evidence.",
    "Raw artifact content stays on the user's machine: you see only artifact ids, detected types and " +
      (p.session.maskingEnabled ? "masked summaries" : "summaries (masking is off for this run)") +
      ". Pass artifact_id to the tools; do not ask the user to paste content.",
  ];

  for (const a of p.artifacts) {
    const source = a.origin === "pasted" ? "given on the command line with --text, stored locally" : "loaded from a local file";
    lines.push(
      "",
      `Artifact ${a.id} (${ROLE_LABELS[a.role]}, ${source})`,
      `Type detected: ${TYPE_LABELS[a.type] ?? a.type}`,
      `Summary: ${JSON.stringify(a.summary, null, 2)}`,
    );
  }

  for (const h of p.har) {
    lines.push(
      "",
      "HAR capture (extract_from_har already ran locally; use the artifact_id values below):",
      JSON.stringify(h, null, 2),
    );
  }

  if (p.image) {
    lines.push(
      "",
      "A screenshot of the SSO error is attached. Read the error code, message text, identity provider, " +
        "URL or host, correlation or request ID and timestamp from it, then call triage_error with what you read.",
    );
  }

  if (p.expectedIssuer) lines.push("", `Expected OIDC Issuer: ${p.expectedIssuer}`);
  if (p.expectedAudience) lines.push("", `Expected OIDC Audience: ${p.expectedAudience}`);

  const textBlock: Anthropic.Beta.BetaTextBlockParam = { type: "text", text: lines.join("\n") };
  if (!p.image) return [textBlock];
  return [
    { type: "image", source: { type: "base64", media_type: p.image.mediaType, data: p.image.data } },
    textBlock,
  ];
}
