import { randomBytes } from "node:crypto";
import { ArtifactStore, type AddArtifactMeta, type StoredArtifact } from "./artifacts/store.js";
import {
  normalizeRoot,
  parseAllowedDirs,
  readArtifactFile,
  type PathPolicy,
} from "./artifacts/files.js";
import { Masker } from "./masking/masker.js";

export interface SessionOptions {
  mask?: boolean;
  allowedRoots?: readonly string[] | null;
  env?: Readonly<Record<string, string | undefined>>;
}

const OFF_VALUES = new Set(["off", "false", "0", "no"]);

function normalizeRoots(roots: readonly string[] | null): readonly string[] | null {
  if (roots === null) return null;
  return roots.map(normalizeRoot).filter((r): r is string => r !== null);
}

export class AuditSession {
  readonly store = new ArtifactStore();
  readonly masker: Masker;
  private roots: readonly string[] | null;
  private readonly allowedDirs: readonly string[] | null;
  private readonly allowedDirsError: string | undefined;
  private readonly masking: boolean;

  constructor(options: SessionOptions = {}) {
    const env = options.env ?? process.env;
    const envOff = OFF_VALUES.has((env["SSO_AUDITOR_MASK"] ?? "").trim().toLowerCase());
    this.masking = options.mask !== undefined ? options.mask : !envOff;
    this.masker = new Masker({ enabled: this.masking, salt: randomBytes(16) });
    const parsed = parseAllowedDirs(env["SSO_AUDITOR_ALLOWED_DIRS"]);
    this.allowedDirs = parsed.dirs;
    this.allowedDirsError = parsed.error;
    this.roots = normalizeRoots(options.allowedRoots ?? null);
  }

  get maskingEnabled(): boolean {
    return this.masking;
  }

  setAllowedRoots(roots: readonly string[] | null): void {
    this.roots = normalizeRoots(roots);
  }

  getAllowedRoots(): readonly string[] | null {
    return this.roots;
  }

  getAllowedDirs(): readonly string[] | null {
    return this.allowedDirs;
  }

  async loadFile(filePath: string): Promise<StoredArtifact> {
    const policy: PathPolicy = {
      roots: this.roots,
      allowedDirs: this.allowedDirs,
      ...(this.allowedDirsError !== undefined ? { allowedDirsError: this.allowedDirsError } : {}),
    };
    const content = await readArtifactFile(filePath, policy);
    return this.store.add(content, { origin: "file", path: filePath });
  }

  addArtifact(content: string, meta?: AddArtifactMeta): StoredArtifact {
    return this.store.add(content, meta);
  }

  getArtifact(id: string): StoredArtifact | undefined {
    return this.store.get(id);
  }

  unmask(text: string): string {
    return this.masker.unmask(text);
  }

  unmaskDeep<T>(value: T): T {
    if (typeof value === "string") return this.masker.unmask(value) as T;
    if (Array.isArray(value)) return value.map((v) => this.unmaskDeep(v)) as T;
    if (value !== null && typeof value === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        out[this.masker.unmask(k)] = this.unmaskDeep(v);
      }
      return out as T;
    }
    return value;
  }
}

export function createSession(options?: SessionOptions): AuditSession {
  return new AuditSession(options);
}

let defaultSession: AuditSession | undefined;

export function getDefaultSession(): AuditSession {
  defaultSession ??= createSession();
  return defaultSession;
}

export function resetDefaultSession(options?: SessionOptions): AuditSession {
  defaultSession = createSession(options);
  return defaultSession;
}
