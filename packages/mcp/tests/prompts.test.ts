import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { TOOL_NAMES } from "@sso-auditor/core";
import { createServer } from "../src/server.js";
import { renderPrompt } from "../src/prompts.js";

let client: Client;
let close: () => Promise<void>;

beforeEach(async () => {
  const server = createServer();
  client = new Client({ name: "test-client", version: "0.0.0" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  close = async () => {
    await client.close();
    await server.close();
  };
});

afterEach(async () => {
  await close();
});

function textOf(result: Awaited<ReturnType<Client["getPrompt"]>>): string {
  expect(result.messages).toHaveLength(1);
  const message = result.messages[0];
  expect(message?.role).toBe("user");
  expect(message?.content.type).toBe("text");
  return message?.content.type === "text" ? message.content.text : "";
}

describe("mcp prompts", () => {
  it("lists the flow prompts", async () => {
    const { prompts } = await client.listPrompts();
    expect(prompts.map((p) => p.name)).toEqual([
      "triage_screenshot", "audit_files", "next_evidence", "plan_integration", "verify_integration",
    ]);
    const audit = prompts.find((p) => p.name === "audit_files");
    expect(audit?.arguments?.find((a) => a.name === "paths")?.required).toBe(true);
  });

  it("plan prompt names plan_integration and verify_integration", async () => {
    const result = await client.getPrompt({
      name: "plan_integration",
      arguments: { idp: "Okta", protocol: "saml", app: "SP metadata at /tmp/sp.xml" },
    });
    const text = textOf(result);
    expect(text).toContain("/tmp/sp.xml");
    expect(text).toContain("plan_integration");
    expect(text).toContain("verify_integration");
  });

  it("verify prompt lists paths and requires them", async () => {
    const result = await client.getPrompt({
      name: "verify_integration",
      arguments: { protocol: "oidc", paths: "/tmp/disc.json, /tmp/id.jwt" },
    });
    const text = textOf(result);
    expect(text).toContain("/tmp/disc.json");
    expect(text).toContain("verify_integration");
    expect(() => renderPrompt("verify_integration", { protocol: "saml", paths: " , " })).toThrow();
  });

  it("triage prompt includes details and triage_error", async () => {
    const result = await client.getPrompt({
      name: "triage_screenshot",
      arguments: { details: "AADSTS50105 on login.microsoftonline.com" },
    });
    const text = textOf(result);
    expect(text).toContain("AADSTS50105");
    expect(text).toContain("triage_error");
    expect(text).toContain("crop");
  });

  it("audit prompt lists paths", async () => {
    const result = await client.getPrompt({
      name: "audit_files",
      arguments: { paths: "/tmp/a.xml\n/tmp/b.xml" },
    });
    const text = textOf(result);
    expect(text).toContain("/tmp/a.xml");
    expect(text).toContain("/tmp/b.xml");
    expect(text).toContain("generate_diagnosis_report");
  });

  it("next_evidence prompt names evidence sources", async () => {
    const text = textOf(await client.getPrompt({ name: "next_evidence", arguments: {} }));
    expect(text).toContain("HAR");
    expect(text).toContain("Okta System Log");
  });

  it("missing required argument is an error", async () => {
    await expect(client.getPrompt({ name: "audit_files" })).rejects.toMatchObject({ code: -32602 });
  });

  it("audit_files with no usable paths is an error", async () => {
    for (const paths of [",", "\n", " , \n "]) {
      await expect(client.getPrompt({ name: "audit_files", arguments: { paths } })).rejects.toMatchObject({
        code: -32602,
      });
    }
  });

  it("unknown prompt is an error", async () => {
    await expect(client.getPrompt({ name: "nope" })).rejects.toMatchObject({ code: -32602 });
  });

  it("prompts use newer tools when present", () => {
    const triage = renderPrompt("triage_screenshot", {}, new Set(["triage_error", "lookup_error_code"]));
    expect(JSON.stringify(triage)).toContain("triage_error");
    const audit = renderPrompt("audit_files", { paths: "/x" }, new Set(["load_artifact"]));
    expect(JSON.stringify(audit)).toContain("load_artifact");
    const evidence = renderPrompt("next_evidence", {}, new Set(["collect_evidence_instructions"]));
    expect(JSON.stringify(evidence)).toContain("collect_evidence_instructions");
  });

  it("omits newer tools absent from the default tool set", () => {
    for (const tool of ["triage_error", "load_artifact", "collect_evidence_instructions"]) {
      if ((TOOL_NAMES as readonly string[]).includes(tool)) continue;
      for (const [name, args] of [
        ["triage_screenshot", {}],
        ["audit_files", { paths: "/x" }],
        ["next_evidence", {}],
      ] as const) {
        expect(JSON.stringify(renderPrompt(name, args))).not.toContain(tool);
      }
    }
  });
  it("audit_files without load_artifact requires confirmation before reading", () => {
    const text = JSON.stringify(renderPrompt("audit_files", { paths: "/x" }, new Set(["lookup_error_code"])));
    expect(text).toContain("confirm");
    expect(text.indexOf("confirm")).toBeLessThan(text.indexOf("read the file"));
  });

  it("audit_files with load_artifact has no confirmation warning", () => {
    const text = JSON.stringify(renderPrompt("audit_files", { paths: "/x" }, new Set(["load_artifact"])));
    expect(text).not.toContain("confirm");
  });

  it("next_evidence privacy depends on load_artifact", () => {
    const withTool = JSON.stringify(renderPrompt("next_evidence", {}, new Set(["load_artifact"])));
    expect(withTool).toContain("by file path");
    const without = JSON.stringify(renderPrompt("next_evidence", {}, new Set()));
    expect(without).not.toContain("by file path");
    expect(without).toContain("AI provider");
    expect(without).toContain("Authorization");
  });

  it("whitespace-only optional args are treated as absent", () => {
    const triage = JSON.stringify(renderPrompt("triage_screenshot", { details: "   " }));
    expect(triage).not.toContain("Details from the user");
    const audit = JSON.stringify(renderPrompt("audit_files", { paths: "/x", context: "  " }));
    expect(audit).not.toContain("Context from the user");
    const ev = JSON.stringify(renderPrompt("next_evidence", { situation: " ", idp: "\t" }));
    expect(ev).not.toContain("What is known");
  });
});
