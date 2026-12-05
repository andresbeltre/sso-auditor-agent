import { copyFileSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path, { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ListRootsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { createSession } from "@sso-auditor/core";
import { createServer } from "../src/server.js";

const FIXTURE = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../fixtures/saml-response-valid.xml",
);

let base: string;
let fileA: string;
let fileB: string;
const closers: Array<() => Promise<void>> = [];

beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), "sso-mcp-roots-"));
  for (const d of ["a", "b"]) {
    mkdirSync(join(base, d));
    copyFileSync(FIXTURE, join(base, d, "x.xml"));
  }
  fileA = join(base, "a", "x.xml");
  fileB = join(base, "b", "x.xml");
});

afterAll(() => rmSync(base, { recursive: true, force: true }));

afterEach(async () => {
  while (closers.length) await closers.pop()?.();
});

async function connect(client: Client) {
  // env: {} keeps the developer's SSO_AUDITOR_* variables out of the test.
  const server = createServer({ session: createSession({ env: {} }) });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  closers.push(async () => {
    await client.close();
    await server.close();
  });
  return server;
}

async function load(client: Client, file: string) {
  const r = await client.callTool({ name: "load_artifact", arguments: { path: file } });
  const text = (r.content as Array<{ text: string }>)[0]!.text;
  return { isError: r.isError === true, text };
}

function rootsClient(roots: () => Promise<{ roots: { uri: string }[] }>) {
  const client = new Client({ name: "c", version: "0.0.0" }, { capabilities: { roots: { listChanged: true } } });
  client.setRequestHandler(ListRootsRequestSchema, roots);
  return client;
}

describe("mcp server session", () => {
  it("uses one session for the server lifetime", async () => {
    const client = new Client({ name: "c", version: "0.0.0" });
    await connect(client);
    const loaded = await load(client, fileA);
    expect(loaded.isError).toBe(false);
    const id = JSON.parse(loaded.text).artifact_id as string;
    const parsed = await client.callTool({ name: "parse_saml_response", arguments: { artifact_id: id } });
    expect(parsed.isError).toBeFalsy();

    const other = new Client({ name: "c2", version: "0.0.0" });
    await connect(other);
    const miss = await other.callTool({ name: "parse_saml_response", arguments: { artifact_id: id } });
    expect(miss.isError).toBe(true);
    expect((miss.content as Array<{ text: string }>)[0]!.text).toContain("Unknown artifact_id");
  });

  it("without roots support, any absolute path loads", async () => {
    const client = new Client({ name: "c", version: "0.0.0" });
    await connect(client);
    expect((await load(client, fileA)).isError).toBe(false);
    expect((await load(client, fileB)).isError).toBe(false);
  });
});

describe("mcp roots", () => {
  it("limits reads to the client's roots", async () => {
    const client = rootsClient(async () => ({ roots: [{ uri: pathToFileURL(join(base, "a")).href }] }));
    await connect(client);
    await vi.waitFor(async () => expect((await load(client, fileA)).isError).toBe(false));
    const b = await load(client, fileB);
    expect(b.isError).toBe(true);
    expect(b.text).toContain("outside the folders");
  });

  it("follows roots/list_changed", async () => {
    let dir = "a";
    const client = rootsClient(async () => ({ roots: [{ uri: pathToFileURL(join(base, dir)).href }] }));
    await connect(client);
    await vi.waitFor(async () => expect((await load(client, fileA)).isError).toBe(false));
    dir = "b";
    await client.sendRootsListChanged();
    await vi.waitFor(async () => expect((await load(client, fileB)).isError).toBe(false));
    const a = await load(client, fileA);
    expect(a.isError).toBe(true);
    expect(a.text).toContain("outside the folders");
  });

  it("the latest roots/list reply wins even when an earlier one arrives last", async () => {
    const pending: Array<(r: { roots: { uri: string }[] }) => void> = [];
    const client = rootsClient(() => new Promise((resolve) => pending.push(resolve)));
    await connect(client);
    await vi.waitFor(() => expect(pending).toHaveLength(1));
    await client.sendRootsListChanged();
    await vi.waitFor(() => expect(pending).toHaveLength(2));
    pending[1]!({ roots: [{ uri: pathToFileURL(join(base, "b")).href }] });
    await vi.waitFor(async () => expect((await load(client, fileB)).isError).toBe(false));
    pending[0]!({ roots: [{ uri: pathToFileURL(join(base, "a")).href }] }); // stale
    await new Promise((r) => setTimeout(r, 20));
    expect((await load(client, fileB)).isError).toBe(false);
    expect((await load(client, fileA)).text).toContain("outside the folders");
  });

  it("refuses reads until roots arrive", async () => {
    const client = rootsClient(() => new Promise(() => {}));
    await connect(client);
    const r = await load(client, fileA);
    expect(r.isError).toBe(true);
    expect(r.text).toContain("shared no folders");
  });

  it("keeps reads refused when roots/list fails", async () => {
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    const client = rootsClient(async () => {
      throw new Error("boom");
    });
    await connect(client);
    await vi.waitFor(() => expect(err).toHaveBeenCalled());
    const r = await load(client, fileA);
    expect(r.isError).toBe(true);
    expect(r.text).toContain("shared no folders");
    err.mockRestore();
  });
});
