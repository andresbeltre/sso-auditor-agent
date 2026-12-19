// Print the setup runbook for this LIVE_TARGET: `sso-auditor plan` with the
// test app's own entity ID, ACS URL and redirect URI filled in. Follow it in
// the admin console, step by step.
import { execFileSync } from "node:child_process";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig, planArgs } from "./config.mjs";

const here = dirname(fileURLToPath(import.meta.url));
// The IdP metadata and client ID come from the console after the app is
// created, so the plan needs neither: fill placeholders for them.
const env = { LIVE_IDP_METADATA: "", LIVE_ISSUER: "https://pending.invalid", LIVE_CLIENT_ID: "pending", ...process.env };
const cfg = loadConfig(env, { forPlan: true });
const extra = process.argv.slice(2); // e.g. --json
try {
  execFileSync(process.execPath, [resolve(here, "../../packages/cli/dist/index.js"), "plan", ...planArgs(cfg), ...extra], { stdio: "inherit" });
} catch (err) {
  process.exit(err.status ?? 1);
}
