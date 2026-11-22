import { describe, it, expect } from "vitest";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Every relative link in the repo's Markdown (outside docs/superpowers, which holds
// historical plans) must point to an existing file, and #anchors into Markdown files
// must match a heading there (GitHub's slug rules).
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const SKIP_DIRS = new Set(["node_modules", "dist", ".git", ".claude"]);
const SKIP_PATHS = [path.join(ROOT, "docs", "superpowers")];

function markdownFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name);
    if (SKIP_DIRS.has(name) || SKIP_PATHS.includes(full)) continue;
    const st = statSync(full);
    if (st.isDirectory()) out.push(...markdownFiles(full));
    else if (name.endsWith(".md")) out.push(full);
  }
  return out;
}

export function slug(heading: string): string {
  return heading
    .trim()
    .toLowerCase()
    .replace(/`/g, "")
    .replace(/[^\p{L}\p{N} _-]/gu, "")
    .replace(/ /g, "-");
}

function anchors(file: string): Set<string> {
  const text = readFileSync(file, "utf8").replace(/```[\s\S]*?```/g, "");
  const seen = new Map<string, number>();
  const out = new Set<string>();
  for (const m of text.matchAll(/^#{1,6}\s+(.+?)\s*#*\s*$/gm)) {
    const base = slug(m[1]!.replace(/\[([^\]]*)\]\([^)]*\)/g, "$1"));
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    out.add(n === 0 ? base : `${base}-${n}`);
  }
  return out;
}

function links(file: string): string[] {
  const text = readFileSync(file, "utf8").replace(/```[\s\S]*?```/g, "").replace(/`[^`\n]*`/g, "");
  return [...text.matchAll(/\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g)].map((m) => m[1]!);
}

describe("documentation links", () => {
  const files = markdownFiles(ROOT);

  it("finds the docs", () => {
    for (const f of ["README.md", "docs/privacy.md", "docs/idp-coverage.md", "packages/cli/README.md"]) {
      expect(files).toContain(path.join(ROOT, f));
    }
  });

  it("slugs headings like GitHub", () => {
    expect(slug("MCP server: masking off")).toBe("mcp-server-masking-off");
    expect(slug("Ping Identity (PingFederate / PingOne)")).toBe("ping-identity-pingfederate--pingone");
    expect(slug("From source (works today)")).toBe("from-source-works-today");
  });

  it.each(markdownFiles(ROOT).map((f) => [path.relative(ROOT, f), f]))("%s: relative links resolve", (_rel, file) => {
    const broken: string[] = [];
    for (const target of links(file)) {
      if (/^[a-z][a-z0-9+.-]*:/i.test(target)) continue; // http:, https:, mailto:
      const [p, hash] = target.split("#") as [string, string | undefined];
      const resolved = p === "" ? file : path.resolve(path.dirname(file), decodeURIComponent(p));
      if (!resolved.startsWith(ROOT) || !existsSync(resolved)) {
        broken.push(`${target} (missing file)`);
        continue;
      }
      if (hash && resolved.endsWith(".md") && !anchors(resolved).has(hash)) broken.push(`${target} (missing anchor)`);
    }
    expect(broken).toEqual([]);
  });
});
