import { readFile, realpath, stat } from "node:fs/promises";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

export const MAX_ARTIFACT_BYTES = 10 * 1024 * 1024;
/** HAR exports routinely exceed 10 MB; only extract_from_har reads them, and never stores the raw file. */
export const MAX_HAR_BYTES = 100 * 1024 * 1024;

export interface ReadOptions {
  maxBytes?: number;
}

export class ArtifactLoadError extends Error {
  readonly path: string;
  readonly reason: string;
  constructor(filePath: string, reason: string) {
    super(`Cannot load "${filePath}": ${reason}`);
    this.name = "ArtifactLoadError";
    this.path = filePath;
    this.reason = reason;
  }
}

export interface PathPolicy {
  /** null = host does not use roots; [] = host declared zero roots. */
  roots: readonly string[] | null;
  allowedDirs: readonly string[] | null;
  allowedDirsError?: string;
}

export function normalizeRoot(rootOrUri: string): string | null {
  if (typeof rootOrUri !== "string") return null;
  if (rootOrUri.startsWith("file://")) {
    try {
      return path.resolve(fileURLToPath(rootOrUri));
    } catch {
      return null;
    }
  }
  if (path.isAbsolute(rootOrUri)) return path.resolve(rootOrUri);
  return null;
}

export function parseAllowedDirs(value: string | undefined): { dirs: string[] | null; error?: string } {
  if (value === undefined || value === "") return { dirs: null };
  const entries = value.split(path.delimiter).filter((e) => e !== "");
  if (entries.length === 0) return { dirs: null };
  if (entries.some((e) => !path.isAbsolute(e))) {
    return {
      dirs: [],
      error: "SSO_AUDITOR_ALLOWED_DIRS contains a non-absolute entry; every entry must be an absolute path",
    };
  }
  return { dirs: entries.map((e) => path.resolve(e)) };
}

async function realDirs(dirs: readonly string[]): Promise<string[]> {
  const out: string[] = [];
  for (const d of dirs) {
    try {
      out.push(await realpath(d));
    } catch {
      // missing root: dropped
    }
  }
  return out;
}

function isInside(root: string, target: string): boolean {
  const rel = path.relative(root, target);
  return rel === "" || (rel !== ".." && !rel.startsWith(".." + path.sep) && !path.isAbsolute(rel));
}

async function resolveViaParent(filePath: string): Promise<string> {
  let current = path.resolve(filePath);
  const rest: string[] = [];
  for (;;) {
    try {
      return path.join(await realpath(current), ...rest);
    } catch {
      const parent = path.dirname(current);
      if (parent === current) return path.resolve(filePath);
      rest.unshift(path.basename(current));
      current = parent;
    }
  }
}

export async function readArtifactFile(
  filePath: string,
  policy: PathPolicy,
  opts: ReadOptions = {},
): Promise<string> {
  const maxBytes = opts.maxBytes ?? MAX_ARTIFACT_BYTES;
  const shown = typeof filePath === "string" ? filePath : String(filePath);
  const fail = (reason: string): never => {
    throw new ArtifactLoadError(shown, reason);
  };

  if (typeof filePath !== "string" || filePath.length === 0) fail("path must be a non-empty string");
  if (filePath.includes("\0")) fail("path contains a NUL character");
  if (!path.isAbsolute(filePath)) fail("only absolute paths are accepted");
  if (policy.allowedDirsError) fail(policy.allowedDirsError);

  // Containment comes before any stat/size/type check so files outside the allowed
  // folders reveal nothing (not even whether they exist).
  const checkInside = async (target: string): Promise<void> => {
    if (policy.roots !== null) {
      if (policy.roots.length === 0) fail("the client shared no folders (MCP roots)");
      const roots = await realDirs(policy.roots);
      if (!roots.some((r) => isInside(r, target))) {
        fail("outside the folders the client shared (MCP roots)");
      }
    }
    if (policy.allowedDirs !== null) {
      const dirs = await realDirs(policy.allowedDirs);
      if (!dirs.some((d) => isInside(d, target))) fail("outside SSO_AUDITOR_ALLOWED_DIRS");
    }
  };

  let real: string;
  try {
    real = await realpath(filePath);
  } catch (err) {
    // The file cannot be resolved: judge the location by its nearest existing parent.
    await checkInside(await resolveViaParent(filePath));
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") return fail("file not found");
    if (code === "EACCES" || code === "EPERM") return fail("permission denied");
    return fail("cannot be read");
  }
  await checkInside(real);

  let st;
  try {
    st = await stat(real);
  } catch {
    return fail("cannot be read");
  }
  if (!st.isFile()) return fail("not a regular file");
  const size = st.size;
  if (size > maxBytes) {
    fail(`file is ${(size / (1024 * 1024)).toFixed(1)} MB; the limit is ${Math.round(maxBytes / (1024 * 1024))} MB`);
  }

  let text: string;
  try {
    text = await readFile(real, "utf-8");
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return fail(code === "EACCES" || code === "EPERM" ? "permission denied" : "cannot be read");
  }
  if (text.includes("\0")) fail("binary file; expected text (XML, base64 or a JWT)");
  return text;
}
