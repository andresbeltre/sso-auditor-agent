import { randomBytes } from "node:crypto";
import { detectInputType } from "../parsers/detect.js";
import type { InputType } from "../types.js";

export type ArtifactOrigin = "file" | "pasted" | "derived";

export interface StoredArtifact {
  readonly id: string;
  readonly type: InputType;
  readonly origin: ArtifactOrigin;
  readonly path?: string;
  readonly derivedFrom?: string;
  readonly sizeBytes: number;
  readonly content: string;
  readonly createdAt: Date;
}

export interface AddArtifactMeta {
  origin?: ArtifactOrigin;
  path?: string;
  derivedFrom?: string;
  type?: InputType;
}

/** In-memory only. Nothing is ever written to disk. */
export class ArtifactStore {
  private readonly items = new Map<string, StoredArtifact>();

  add(content: string, meta: AddArtifactMeta = {}): StoredArtifact {
    const text = content.charCodeAt(0) === 0xfeff ? content.slice(1) : content;
    let id: string;
    do {
      id = `art_${randomBytes(4).toString("hex")}`;
    } while (this.items.has(id));
    const artifact: StoredArtifact = {
      id,
      type: meta.type ?? detectInputType(text),
      origin: meta.origin ?? "pasted",
      ...(meta.path !== undefined ? { path: meta.path } : {}),
      ...(meta.derivedFrom !== undefined ? { derivedFrom: meta.derivedFrom } : {}),
      sizeBytes: Buffer.byteLength(text, "utf-8"),
      content: text,
      createdAt: new Date(),
    };
    this.items.set(id, artifact);
    return artifact;
  }

  get(id: string): StoredArtifact | undefined {
    return this.items.get(id);
  }

  list(): StoredArtifact[] {
    return [...this.items.values()];
  }

  get size(): number {
    return this.items.size;
  }

  clear(): void {
    this.items.clear();
  }
}
