import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ListRootsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { createServer } from "../src/server.js";
import { listClientRoots, rootUrisToPaths } from "../src/roots.js";

const closers: Array<() => Promise<void>> = [];

afterEach(async () => {
  while (closers.length) await closers.pop()?.();
});

async function connect(client: Client) {
  const server = createServer();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  closers.push(async () => {
    await client.close();
    await server.close();
  });
  return server;
}

describe("listClientRoots", () => {
  it("returns local paths of file:// roots", async () => {
    const client = new Client({ name: "c", version: "0.0.0" }, { capabilities: { roots: {} } });
    client.setRequestHandler(ListRootsRequestSchema, async () => ({
      roots: [{ uri: "file:///tmp/case-1" }, { uri: "file:///tmp/my%20case" }],
    }));
    const server = await connect(client);
    expect(await listClientRoots(server)).toEqual([
      fileURLToPath("file:///tmp/case-1"),
      fileURLToPath("file:///tmp/my%20case"),
    ]);
  });

  it("returns undefined without the roots capability", async () => {
    const server = await connect(new Client({ name: "c", version: "0.0.0" }));
    expect(await listClientRoots(server)).toBeUndefined();
  });
});

describe("rootUrisToPaths", () => {
  it("keeps local file:// roots and skips others and malformed URIs", () => {
    const roots = [
      { uri: "file:///tmp/case-1" },
      { uri: "https://example.com/x" },
      { uri: "file://remote-host/share" },
    ];
    expect(rootUrisToPaths(roots)).toEqual([fileURLToPath("file:///tmp/case-1")]);
  });
});
