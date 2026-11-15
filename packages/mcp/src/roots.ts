import { fileURLToPath } from "node:url";
import type { Server } from "@modelcontextprotocol/sdk/server/index.js";

/**
 * Ask the connected client for its workspace roots and return them as local
 * paths. Returns undefined when the client did not declare the `roots`
 * capability; non-file:// roots are skipped.
 *
 * NOTE: Phase 2 will wire this function into core's upcoming allowed-roots
 * API. Nothing calls it yet.
 */
export async function listClientRoots(server: Server): Promise<string[] | undefined> {
  if (!server.getClientCapabilities()?.roots) return undefined;
  const { roots } = await server.listRoots();
  return rootUrisToPaths(roots);
}

/** Convert root URIs to local paths, skipping non-file:// and unconvertible URIs. */
export function rootUrisToPaths(roots: ReadonlyArray<{ uri: string }>): string[] {
  const paths: string[] = [];
  for (const root of roots) {
    if (!root.uri.startsWith("file://")) continue;
    try {
      paths.push(fileURLToPath(root.uri));
    } catch {
      // Not a local path (for example a remote host): skip it.
    }
  }
  return paths;
}
