import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { VERSION } from "../src/version.js";

const read = (rel: string) => readFileSync(new URL(rel, import.meta.url), "utf8");
const pkg = JSON.parse(read("../package.json")) as Record<string, any>;

describe("package metadata", () => {
  it("has the expected identity", () => {
    expect(pkg.name).toBe("@sso-auditor/mcp");
    expect(pkg.version).toBe("0.1.0");
    expect(pkg.license).toBe("MIT");
    expect(pkg.files).toEqual(["dist"]);
    expect(pkg.bin).toEqual({ "sso-auditor-mcp": "./dist/stdio.js" });
  });

  it("depends only on the sdk and core", () => {
    expect(Object.keys(pkg.dependencies).sort()).toEqual([
      "@modelcontextprotocol/sdk",
      "@sso-auditor/core",
    ]);
    expect(pkg.dependencies["@sso-auditor/core"]).toBe("0.1.0");
    const all = JSON.stringify({
      d: pkg.dependencies,
      dev: pkg.devDependencies,
      peer: pkg.peerDependencies,
      opt: pkg.optionalDependencies,
    });
    expect(all).not.toContain("@sso-auditor/cli");
    expect(all).not.toContain("@anthropic-ai/sdk");
  });

  it("VERSION matches package version", () => {
    expect(VERSION).toBe(pkg.version);
  });

  it("keeps transports out of server.ts", () => {
    const src = read("../src/server.ts");
    expect(src).not.toContain("stdio");
    expect(src).not.toContain("streamableHttp");
  });
});
