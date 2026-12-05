import { describe, it, expect, afterEach } from "vitest";
import {
  mkdtempSync, writeFileSync, rmSync, symlinkSync, truncateSync, readFileSync, mkdirSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { ArtifactStore } from "../src/artifacts/store.js";
import { ArtifactLoadError, MAX_ARTIFACT_BYTES } from "../src/artifacts/files.js";
import { createSession, getDefaultSession, resetDefaultSession } from "../src/session.js";

const here = dirname(fileURLToPath(import.meta.url));
const idpFixture = readFileSync(resolve(here, "../../../fixtures/idp-metadata.xml"), "utf-8");

const dirs: string[] = [];
function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), "sso-art-"));
  dirs.push(d);
  return d;
}
afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

async function failure(p: Promise<unknown>): Promise<ArtifactLoadError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(ArtifactLoadError);
    return e as ArtifactLoadError;
  }
  throw new Error("expected rejection");
}

describe("artifact store and paths", () => {
  it("store assigns short ids and detects type", () => {
    const store = new ArtifactStore();
    const a = store.add(idpFixture);
    expect(a.id).toMatch(/^art_[0-9a-f]{8}$/);
    expect(a.type).toBe("idp_metadata_xml");
    expect(a.origin).toBe("pasted");
    expect(store.get(a.id)?.content).toBe(idpFixture);
    expect(store.size).toBe(1);
    expect(store.list()).toHaveLength(1);
    store.clear();
    expect(store.size).toBe(0);
  });

  it("store strips a leading BOM", () => {
    const store = new ArtifactStore();
    expect(store.add("﻿<a/>").content).toBe("<a/>");
  });

  it("loads an absolute path inside the roots", async () => {
    const dir = tmp();
    writeFileSync(join(dir, "a.xml"), idpFixture);
    const s = createSession({ allowedRoots: [dir], env: {} });
    const art = await s.loadFile(join(dir, "a.xml"));
    expect(art.origin).toBe("file");
    expect(art.path).toBe(join(dir, "a.xml"));
    expect(s.getArtifact(art.id)).toBe(art);
  });

  it("accepts file:// roots", async () => {
    const dir = tmp();
    writeFileSync(join(dir, "a.xml"), idpFixture);
    const s = createSession({ env: {} });
    s.setAllowedRoots([pathToFileURL(dir).href, "https://example.com/x"]);
    expect(s.getAllowedRoots()).toHaveLength(1);
    await expect(s.loadFile(join(dir, "a.xml"))).resolves.toBeDefined();
  });

  it("refuses relative paths", async () => {
    const s = createSession({ env: {} });
    for (const p of ["fixtures/idp-metadata.xml", "~/x.xml"]) {
      const e = await failure(s.loadFile(p));
      expect(e.message).toContain("only absolute paths");
    }
  });

  it("refuses paths outside the roots", async () => {
    const dir = tmp();
    const dir2 = tmp();
    writeFileSync(join(dir2, "a.xml"), idpFixture);
    const s = createSession({ allowedRoots: [dir], env: {} });
    const e = await failure(s.loadFile(join(dir2, "a.xml")));
    expect(e.message).toContain("outside the folders");
  });

  it("refuses everything when the client shared no roots", async () => {
    const dir = tmp();
    writeFileSync(join(dir, "a.xml"), idpFixture);
    const s = createSession({ env: {} });
    s.setAllowedRoots([]);
    const e = await failure(s.loadFile(join(dir, "a.xml")));
    expect(e.message).toContain("shared no folders");
  });

  it("refuses a symlink that escapes the root", async () => {
    const dir = tmp();
    const dir2 = tmp();
    writeFileSync(join(dir2, "secret.xml"), idpFixture);
    symlinkSync(join(dir2, "secret.xml"), join(dir, "link.xml"));
    const s = createSession({ allowedRoots: [dir], env: {} });
    const e = await failure(s.loadFile(join(dir, "link.xml")));
    expect(e.message).toContain("outside");
  });

  it("applies SSO_AUDITOR_ALLOWED_DIRS on top of roots", async () => {
    const dir = tmp();
    const dir2 = tmp();
    writeFileSync(join(dir, "a.xml"), idpFixture);
    writeFileSync(join(dir2, "a.xml"), idpFixture);
    const s = createSession({ env: { SSO_AUDITOR_ALLOWED_DIRS: dir } });
    await expect(s.loadFile(join(dir, "a.xml"))).resolves.toBeDefined();
    const e = await failure(s.loadFile(join(dir2, "a.xml")));
    expect(e.message).toContain("SSO_AUDITOR_ALLOWED_DIRS");

    const bad = createSession({ env: { SSO_AUDITOR_ALLOWED_DIRS: "relative/dir" } });
    const e2 = await failure(bad.loadFile(join(dir, "a.xml")));
    expect(e2.message).toContain("SSO_AUDITOR_ALLOWED_DIRS");
  });

  it("refuses ../ traversal out of the root", async () => {
    const base = tmp();
    mkdirSync(join(base, "root"));
    mkdirSync(join(base, "other"));
    writeFileSync(join(base, "other", "a.xml"), idpFixture);
    const s = createSession({ allowedRoots: [join(base, "root")], env: {} });
    const e = await failure(s.loadFile(join(base, "root", "../other/a.xml")));
    expect(e.message).toContain("outside");
  });

  it("refuses a sibling directory sharing the root's name prefix", async () => {
    const base = tmp();
    mkdirSync(join(base, "x"));
    mkdirSync(join(base, "x-evil"));
    writeFileSync(join(base, "x-evil", "a.xml"), idpFixture);
    const s = createSession({ allowedRoots: [join(base, "x")], env: {} });
    const e = await failure(s.loadFile(join(base, "x-evil", "a.xml")));
    expect(e.message).toContain("outside");
  });

  it("accepts a file of exactly the maximum size", async () => {
    const dir = tmp();
    const f = join(dir, "exact.txt");
    writeFileSync(f, "a".repeat(MAX_ARTIFACT_BYTES));
    const s = createSession({ allowedRoots: [dir], env: {} });
    await expect(s.loadFile(f)).resolves.toBeDefined();
  });

  it("requires both roots and SSO_AUDITOR_ALLOWED_DIRS to allow the path", async () => {
    const dir = tmp();
    const dirs2 = tmp();
    writeFileSync(join(dir, "a.xml"), idpFixture);
    const s = createSession({ allowedRoots: [dir], env: { SSO_AUDITOR_ALLOWED_DIRS: dirs2 } });
    const e = await failure(s.loadFile(join(dir, "a.xml")));
    expect(e.message).toContain("SSO_AUDITOR_ALLOWED_DIRS");
  });

  it("refuses a NUL in the path", async () => {
    const e = await failure(createSession({ env: {} }).loadFile("/tmp/a\0b.xml"));
    expect(e.message).toContain("NUL");
  });

  it("refuses a directory inside the root as not a regular file", async () => {
    const dir = tmp();
    mkdirSync(join(dir, "sub"));
    const s = createSession({ allowedRoots: [dir], env: {} });
    const e = await failure(s.loadFile(join(dir, "sub")));
    expect(e.message).toContain("not a regular file");
  });

  it("refuses files over 10 MB", async () => {
    const dir = tmp();
    const f = join(dir, "big.xml");
    writeFileSync(f, "SECRETCONTENT");
    truncateSync(f, MAX_ARTIFACT_BYTES + 1);
    const e = await failure(createSession({ env: {} }).loadFile(f));
    expect(e.message).toContain("limit is 10 MB");
    expect(e.message).not.toContain("SECRETCONTENT");
  });

  it("refuses binary files", async () => {
    const dir = tmp();
    const f = join(dir, "b.xml");
    writeFileSync(f, "<a>\0SECRET");
    const e = await failure(createSession({ env: {} }).loadFile(f));
    expect(e.message).toContain("binary");
    expect(e.message).not.toContain("SECRET");
  });

  it("missing file error names only the path", async () => {
    const dir = tmp();
    const p = join(dir, "nope.xml");
    const e = await failure(createSession({ env: {} }).loadFile(p));
    expect(e.message).toBe(`Cannot load "${p}": file not found`);
  });

  it("masking defaults on and honors SSO_AUDITOR_MASK=off and the mask option", () => {
    expect(createSession({ env: {} }).maskingEnabled).toBe(true);
    expect(createSession({ env: { SSO_AUDITOR_MASK: "off" } }).maskingEnabled).toBe(false);
    expect(createSession({ env: { SSO_AUDITOR_MASK: "No" } }).maskingEnabled).toBe(false);
    expect(createSession({ mask: true, env: { SSO_AUDITOR_MASK: "off" } }).maskingEnabled).toBe(true);
    expect(createSession({ mask: false, env: {} }).maskingEnabled).toBe(false);
  });

  it("getDefaultSession returns one session until reset", () => {
    const a = getDefaultSession();
    expect(getDefaultSession()).toBe(a);
    const b = resetDefaultSession({ env: {} });
    expect(b).not.toBe(a);
    expect(getDefaultSession()).toBe(b);
  });
});
