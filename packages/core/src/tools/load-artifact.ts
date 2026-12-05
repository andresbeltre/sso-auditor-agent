import { ArtifactLoadError } from "../artifacts/files.js";
import { summarizeArtifact } from "./summaries.js";
import type { ToolModule } from "./context.js";

export const loadArtifactTool: ToolModule = {
  definition: {
    name: "load_artifact",
    description:
      "Load a local SSO artifact file (SAML response, metadata XML, JWT, base64 assertion) by absolute path. The raw content stays on this machine. Returns an artifact_id to pass to the other tools, the detected type and a masked summary.",
    input_schema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Absolute path to a local file (max 10 MB). Relative paths and ~ are refused.",
        },
      },
      required: ["path"],
    },
  },
  handler: async (input, ctx) => {
    const filePath = input["path"];
    if (typeof filePath !== "string" || !filePath.trim()) {
      return { success: false, error: "'path' must be a non-empty string" };
    }
    try {
      const a = await ctx.session.loadFile(filePath);
      let summary: Record<string, unknown>;
      try {
        summary = summarizeArtifact(a, ctx.session.masker);
      } catch {
        summary = { note: "Could not summarize this file; pass artifact_id to a parse tool." };
      }
      return {
        success: true,
        data: {
          artifact_id: a.id,
          type: a.type,
          path: a.path,
          sizeBytes: a.sizeBytes,
          summary,
          hint: "Pass artifact_id to the other tools instead of pasting content.",
        },
      };
    } catch (err) {
      if (err instanceof ArtifactLoadError) return { success: false, error: err.message };
      throw err;
    }
  },
};
