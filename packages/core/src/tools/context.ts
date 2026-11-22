import type { AuditSession } from "../session.js";
import type { StoredArtifact } from "../artifacts/store.js";
import { ArtifactLoadError, MAX_ARTIFACT_BYTES } from "../artifacts/files.js";
import type { ToolDefinition, ToolResult } from "./types.js";
import { looksLikeHar } from "../har/detect.js";

export const HAR_REFUSAL =
  "This is a HAR capture (browser network log). Call extract_from_har with its artifact_id or absolute path; it returns only the sign-in parts.";

export interface ToolContext {
  session: AuditSession;
}

export type ToolHandler = (
  input: Record<string, unknown>,
  ctx: ToolContext,
) => ToolResult | Promise<ToolResult>;

export interface ToolModule {
  definition: ToolDefinition;
  handler: ToolHandler;
}

export const PASTED_NOTE =
  "This content was pasted into the conversation, so it has already been sent to your AI provider. To keep raw data on this machine, call load_artifact with the file's absolute path and pass the returned artifact_id instead.";

export const ARTIFACT_INPUT_PROPERTIES = {
  artifact_id: {
    type: "string",
    description: "Id returned by load_artifact (or another tool). Raw data stays local.",
  },
  path: {
    type: "string",
    description: "Absolute path to a local file; it is read locally and never sent to the AI.",
  },
} as const;

export type ResolvedInput = { content: string; artifact: StoredArtifact; pasted: boolean };

function nonEmpty(v: unknown): v is string {
  return typeof v === "string" && v.trim() !== "";
}

export async function resolveArtifactInput(
  input: Record<string, unknown>,
  ctx: ToolContext,
  pastedField: string,
): Promise<ResolvedInput | { error: string }> {
  const r = await resolveAny(input, ctx, pastedField);
  if (!("error" in r) && looksLikeHar(r.content)) return { error: HAR_REFUSAL };
  return r;
}

async function resolveAny(
  input: Record<string, unknown>,
  ctx: ToolContext,
  pastedField: string,
): Promise<ResolvedInput | { error: string }> {
  const id = input["artifact_id"];
  const filePath = input["path"];
  const pasted = input[pastedField];
  const given = [id, filePath, pasted].filter(nonEmpty).length;
  if (given !== 1) {
    return { error: `Provide exactly one of "artifact_id", "path" or "${pastedField}".` };
  }
  if (nonEmpty(id)) {
    const artifact = ctx.session.getArtifact(id);
    if (!artifact) {
      return {
        error: `Unknown artifact_id "${id}". Artifact ids only last while this server or CLI run is alive; load the file again with load_artifact using its absolute path.`,
      };
    }
    return { content: artifact.content, artifact, pasted: false };
  }
  if (nonEmpty(filePath)) {
    try {
      const artifact = await ctx.session.loadFile(filePath);
      return { content: artifact.content, artifact, pasted: false };
    } catch (err) {
      if (err instanceof ArtifactLoadError) return { error: err.message };
      throw err;
    }
  }
  const content = pasted as string;
  const bytes = Buffer.byteLength(content, "utf-8");
  if (bytes > MAX_ARTIFACT_BYTES) {
    return {
      error: `Pasted content is ${(bytes / (1024 * 1024)).toFixed(1)} MB; the limit is 10 MB. Save it to a file and use load_artifact.`,
    };
  }
  const artifact = ctx.session.addArtifact(content, { origin: "pasted" });
  return { content: artifact.content, artifact, pasted: true };
}

/** Adds artifact_id (and the pasted note when relevant) to a result object. */
export function withArtifact<T extends object>(
  data: T,
  r: ResolvedInput,
): T & { artifact_id: string; privacyNote?: string } {
  return {
    ...data,
    artifact_id: r.artifact.id,
    ...(r.pasted ? { privacyNote: PASTED_NOTE } : {}),
  };
}

/** Alias kept for Phase 4 callers; tools are registered as ToolModules. */
export type RegisteredTool = ToolModule;
