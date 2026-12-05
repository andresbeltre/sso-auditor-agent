#!/usr/bin/env node
// Spawns an MCP stdio server and does a raw JSON-RPC round trip (no SDK, no
// network). Usage: mcp-roundtrip.mjs <bin-path or .js file> [expected-tool-count]
// Without a count, the count of the repo's built core (packages/core/dist) is expected.
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

const [bin, expectedArg] = process.argv.slice(2);
const expected =
  expectedArg !== undefined
    ? Number(expectedArg)
    : (await import(new URL("../packages/core/dist/index.js", import.meta.url).href)).TOOL_DEFINITIONS.length;
if (!bin || !Number.isInteger(expected) || expected < 1) {
  console.error("usage: mcp-roundtrip.mjs <bin-path or .js file> [expected-tool-count]");
  process.exit(2);
}

// A .js path (e.g. packages/mcp/dist/stdio.js from a source build, not executable) runs under node.
const [cmd, cmdArgs] = bin.endsWith(".js") ? [process.execPath, [bin]] : [bin, []];
const child = spawn(cmd, cmdArgs, { stdio: ["pipe", "pipe", "pipe"] });
let stderrBuf = "";
let done = false;
const replies = new Map();

function fail(msg) {
  if (done) return;
  done = true;
  console.error(`MCP ROUNDTRIP FAIL: ${msg}`);
  if (stderrBuf) console.error(`--- server stderr ---\n${stderrBuf}`);
  child.kill("SIGKILL");
  process.exit(1);
}

const timer = setTimeout(() => fail("timeout after 15s"), 15000);

child.stderr.on("data", (d) => {
  stderrBuf += d;
});
child.on("error", (e) => fail(`spawn error: ${e.message}`));
child.on("exit", (code, sig) => {
  if (!done) fail(`server exited early (code=${code}, signal=${sig}) before all replies`);
});
child.stdin.on("error", () => {});

const rl = createInterface({ input: child.stdout });
rl.on("line", (line) => {
  if (done || line.trim() === "") return;
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return fail(`non-JSON stdout line: ${JSON.stringify(line.slice(0, 200))}`);
  }
  if (msg && msg.id !== undefined) replies.set(msg.id, msg);
  try {
    step();
  } catch (e) {
    fail(e.message);
  }
});

const send = (m) => child.stdin.write(JSON.stringify({ jsonrpc: "2.0", ...m }) + "\n");
let stage = 0;

function need(id) {
  const r = replies.get(id);
  if (!r) return null;
  if (r.error) throw new Error(`id ${id} returned error: ${JSON.stringify(r.error)}`);
  return r.result;
}

function step() {
  if (stage === 0) {
    const init = need(1);
    if (!init) return;
    if (init.serverInfo?.name !== "sso-auditor") {
      throw new Error(`serverInfo.name is ${JSON.stringify(init.serverInfo?.name)}`);
    }
    if (typeof init.instructions !== "string" || init.instructions.trim() === "") {
      throw new Error("instructions empty");
    }
    stage = 1;
    send({ method: "notifications/initialized" });
    send({ id: 2, method: "tools/list", params: {} });
    send({
      id: 3,
      method: "tools/call",
      params: { name: "lookup_error_code", arguments: { code: "AADSTS50105" } },
    });
  }
  if (stage === 1) {
    const list = need(2);
    const call = need(3);
    if (!list || !call) return;
    const tools = list.tools ?? [];
    if (tools.length !== expected) throw new Error(`tool count ${tools.length}, expected ${expected}`);
    if (!tools.some((t) => t.name === "lookup_error_code")) throw new Error("lookup_error_code missing");
    if (call.isError) throw new Error(`lookup_error_code isError: ${JSON.stringify(call.content)}`);
    done = true;
    clearTimeout(timer);
    console.log(`MCP ROUNDTRIP OK (${tools.length} tools)`);
    child.kill();
    process.exit(0);
  }
}

send({
  id: 1,
  method: "initialize",
  params: {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "pack-check", version: "0" },
  },
});
