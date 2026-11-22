import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type Anthropic from "@anthropic-ai/sdk";
import type { AgentClient } from "../src/agent/agent.js";
import { runAudit, IMAGE_WARNING, NO_MASK_WARNING, type AuditOptions } from "../src/cli.js";
import { FIXTURES, HAR_PERSONAL, PERSONAL_XML, SECRETS } from "./helpers.js";

type Params = Parameters<AgentClient["beta"]["messages"]["stream"]>[0];
type Reply = (params: Params) => Partial<Anthropic.Beta.BetaMessage>;

/** Records a deep copy of every request; each reply is computed from the request it answers. */
function fakeClient(replies: Reply[]) {
  const calls: Params[] = [];
  let i = 0;
  const client = {
    calls,
    beta: {
      messages: {
        stream(params: Params) {
          calls.push(structuredClone(params));
          const reply = replies[i++];
          return {
            finalMessage: async () => {
              if (!reply) throw new Error("fake client: no more replies");
              return reply(params) as Anthropic.Beta.BetaMessage;
            },
          };
        },
      },
    },
  };
  return client as unknown as AgentClient & { calls: Params[] };
}

const firstId = (p: Params) => JSON.stringify(p.messages[0]).match(/art_[0-9a-f]{8}/)![0];
const lastToolResult = (p: Params) => {
  const last = p.messages[p.messages.length - 1]!;
  return (last.content as { content: string }[])[0]!.content;
};
const toolUse = (id: string, name: string, input: object): Reply => () => ({
  stop_reason: "tool_use",
  content: [{ type: "tool_use", id, name, input }] as Anthropic.Beta.BetaContentBlock[],
});

/** parse_saml_response on the first artifact id, then a report quoting the (masked) NameID it saw. */
function auditScript(): Reply[] {
  return [
    (p) => toolUse("t1", "parse_saml_response", { artifact_id: firstId(p) })(p),
    (p) => {
      const parsed = JSON.parse(lastToolResult(p)) as { assertions: { subject: { nameId: string } }[] };
      const nameId = parsed.assertions[0]!.subject.nameId;
      return toolUse("t2", "generate_diagnosis_report", {
        summary: `NameID ${nameId} does not match the expected user.`,
        protocol: "saml",
        issues: [],
      })(p);
    },
  ];
}

async function run(opts: Partial<AuditOptions>, replies: Reply[]) {
  const client = fakeClient(replies);
  const out: string[] = [];
  const err: string[] = [];
  const code = await runAudit({ mask: true, ...opts }, { client, out: (s) => out.push(s), err: (s) => err.push(s) });
  return { code, client, out: out.join("\n"), err: err.join("\n"), sent: JSON.stringify(client.calls) };
}

function assertNoSecrets(sent: string, extra: readonly string[] = []) {
  for (const s of [...SECRETS, ...extra]) expect(sent, `request leaked ${s}`).not.toContain(s);
}

let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "sso-cli-run-"));
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe("runAudit privacy", () => {
  const files = {
    input: PERSONAL_XML,
    idpMetadata: join(FIXTURES, "idp-metadata.xml"),
    spMetadata: join(FIXTURES, "sp-metadata.xml"),
  };

  it("no raw fixture content or personal values in any request; tools get artifact ids", async () => {
    const r = await run(files, auditScript());
    expect(r.code).toBe(0);
    expect(r.client.calls).toHaveLength(2);
    assertNoSecrets(r.sent);
    for (const f of Object.values(files)) {
      expect(r.sent).not.toContain(f);
      const raw = readFileSync(f, "utf-8");
      // No line of real content (beyond trivial ones) appears in any request.
      for (const line of raw.split("\n").map((l) => l.trim()).filter((l) => l.length > 60)) {
        expect(r.sent).not.toContain(line);
      }
    }
    const assistant = r.client.calls[1]!.messages[1]!;
    expect(JSON.stringify(assistant)).toMatch(/"artifact_id":"art_[0-9a-f]{8}"/);
  });

  it("terminal report is unmasked while requests were masked", async () => {
    for (const json of [false, true]) {
      const r = await run({ ...files, json }, auditScript());
      expect(r.code).toBe(0);
      expect(r.out).toContain("Jane.Doe@Contoso.com");
      expect(r.sent).not.toContain("Jane.Doe@Contoso.com");
      if (json) expect(JSON.parse(r.out).summary).toContain("Jane.Doe@Contoso.com");
    }
  });

  it("--text with an email is not sent raw", async () => {
    const r = await run({ text: "AADSTS50105: user Jane.Doe@contoso.com is not assigned" }, [
      toolUse("t1", "generate_diagnosis_report", { summary: "Not assigned.", protocol: "saml", issues: [] }),
    ]);
    expect(r.code).toBe(0);
    expect(JSON.stringify(r.client.calls[0]!.messages)).toContain("AADSTS50105");
    assertNoSecrets(r.sent);
  });

  it("--no-mask warns and sends real values, still never raw content", async () => {
    const r = await run({ ...files, mask: false }, auditScript());
    expect(r.code).toBe(0);
    expect(r.err).toContain(NO_MASK_WARNING);
    expect(r.sent).toContain("Jane.Doe@Contoso.com");
    expect(r.sent).not.toContain("<saml:Assertion");
    expect(r.sent).not.toContain("SIGVALUEzzz123");
    expect(r.out).toContain("Jane.Doe@Contoso.com");
  });

  it("ignores SSO_AUDITOR_MASK: masking stays on without --no-mask", async () => {
    const prev = process.env["SSO_AUDITOR_MASK"];
    process.env["SSO_AUDITOR_MASK"] = "off";
    try {
      const r = await run(files, auditScript());
      assertNoSecrets(r.sent);
    } finally {
      if (prev === undefined) delete process.env["SSO_AUDITOR_MASK"];
      else process.env["SSO_AUDITOR_MASK"] = prev;
    }
  });

  it("--image sends an image block first and warns", async () => {
    const png = join(dir, "error.png");
    const bytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 9, 9, 9]);
    writeFileSync(png, bytes);
    const r = await run({ image: png }, [
      toolUse("t1", "triage_error", { error_code: "AADSTS50105" }),
      toolUse("t2", "generate_diagnosis_report", { summary: "Not assigned.", protocol: "saml", issues: [] }),
    ]);
    expect(r.code).toBe(0);
    expect(r.err).toContain(IMAGE_WARNING);
    const first = r.client.calls[0]!.messages[0]!.content as Anthropic.Beta.BetaContentBlockParam[];
    expect(first[0]).toEqual({
      type: "image",
      source: { type: "base64", media_type: "image/png", data: bytes.toString("base64") },
    });
    expect(JSON.stringify(first[1])).toContain("triage_error");
    expect(r.sent).not.toContain(png);
  });

  it("--image refuses a non-image and sends nothing", async () => {
    const fake = join(dir, "fake.png");
    writeFileSync(fake, "hello");
    const r = await run({ image: fake }, []);
    expect(r.code).toBe(1);
    expect(r.err).toContain("not a PNG, JPEG, GIF or WebP");
    expect(r.client.calls).toHaveLength(0);
  });

  it("--har sends derived ids only", async () => {
    const r = await run({ har: join(FIXTURES, "har", "saml-post.har") }, [
      toolUse("t1", "generate_diagnosis_report", { summary: "ok", protocol: "saml", issues: [] }),
    ]);
    expect(r.code).toBe(0);
    expect(r.sent).toMatch(/art_[0-9a-f]{8}/);
    assertNoSecrets(r.sent, HAR_PERSONAL);
    expect(r.sent).not.toContain(FIXTURES);
  });

  it("sends --issuer/--audience as given and warns when -i and --text are both set", async () => {
    const r = await run(
      { ...files, text: "AADSTS50105", issuer: "https://idp.example.com", audience: "api://app-123" },
      [toolUse("t1", "generate_diagnosis_report", { summary: "ok", protocol: "oidc", issues: [] })],
    );
    expect(r.code).toBe(0);
    expect(r.sent).toContain("Expected OIDC Issuer: https://idp.example.com");
    expect(r.sent).toContain("Expected OIDC Audience: api://app-123");
    expect(r.err).toContain("ignoring --text");
    expect(JSON.stringify(r.client.calls[0]!.messages)).not.toContain("AADSTS50105"); // --text was ignored
  });

  it("missing input or unreadable -i exits 1 and sends nothing", async () => {
    for (const opts of [{}, { input: join(dir, "missing.xml") }]) {
      const r = await run(opts, []);
      expect(r.code).toBe(1);
      expect(r.err).toContain("Error:");
      expect(r.client.calls).toHaveLength(0);
    }
  });
});
