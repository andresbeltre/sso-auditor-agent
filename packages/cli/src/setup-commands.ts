import { resolve } from "node:path";
import chalk from "chalk";
import { createSession, executeTool } from "@sso-auditor/core";
import type { IntegrationPlan, VerificationResult } from "@sso-auditor/core";

export interface SetupIO {
  out: (s: string) => void;
  err: (s: string) => void;
}

export interface PlanOptions {
  idp?: string;
  protocol?: string;
  name?: string;
  entityId?: string;
  acsUrl?: string;
  signOnUrl?: string;
  nameIdFormat?: string;
  attribute?: string[];
  redirectUri?: string[];
  appType?: string;
  spMetadata?: string;
  json?: boolean;
}

export interface VerifyOptions {
  protocol?: string;
  idp?: string;
  entityId?: string;
  acsUrl?: string;
  nameIdFormat?: string;
  clientId?: string;
  issuer?: string;
  idpMetadata?: string;
  spMetadata?: string;
  samlResponse?: string;
  discovery?: string;
  idToken?: string;
  json?: boolean;
}

/** The core tools take absolute paths; the CLI accepts paths relative to the working directory. */
const abs = (p: string | undefined) => (p ? resolve(p) : undefined);

function compact(o: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(o).filter(([, v]) => v !== undefined && !(Array.isArray(v) && v.length === 0)),
  );
}

// Plain-text renderers. Local files may hold real values, so the CLI runs
// without masking: the output stays in this terminal, nothing goes to a model.

export function formatPlan(p: IntegrationPlan): string {
  const lines: string[] = [];
  lines.push(chalk.bold(p.guide.title));
  if (p.guide.adminRole) lines.push(chalk.dim(`Admin role: ${p.guide.adminRole}`));
  lines.push(chalk.dim(`Source: ${p.guide.sourceUrl} (${p.guide.verification})`));
  lines.push("");
  if (p.missing.length > 0) {
    lines.push(chalk.yellow(`Missing values: ${p.missing.map((m) => m.vendorName).join(", ")}`));
    lines.push("");
  }
  if (p.preflight.length > 0) {
    lines.push(chalk.bold("Preflight"));
    for (const f of p.preflight) {
      const tag = f.severity === "error" ? chalk.red("ERROR") : chalk.yellow("WARN ");
      lines.push(`  ${tag} ${f.message}`);
    }
    lines.push("");
  }
  lines.push(chalk.bold("Steps"));
  for (const s of p.steps) {
    const who = s.side === "idp" ? "IdP" : "App";
    lines.push(`  ${String(s.number).padStart(2)}. [${who}] ${s.action}`);
    if (s.menuPath) lines.push(chalk.dim(`      Path: ${s.menuPath}${s.pathConfirmed ? "" : " (not confirmed by the vendor page)"}`));
    if (s.note) lines.push(chalk.dim(`      Note: ${s.note}`));
  }
  lines.push("");
  lines.push(chalk.bold("Hand to the app"));
  for (const h of p.handoff) {
    lines.push(`  - ${h.idpLabel} -> ${h.spMeaning}${h.secret ? chalk.red(" (secret: secret store only)") : ""}`);
    lines.push(chalk.dim(`    ${h.where}`));
  }
  if (p.guide.limits.length > 0) {
    lines.push("");
    lines.push(chalk.bold("Limits"));
    for (const l of p.guide.limits) lines.push(`  - ${l}`);
  }
  lines.push("");
  lines.push(chalk.bold("Verify"));
  for (const v of p.verify) lines.push(`  - ${v}`);
  lines.push("");
  lines.push(p.ready ? chalk.green("Ready: no preflight errors and no missing values.") : chalk.red("Not ready: fix the preflight errors and missing values first."));
  return lines.join("\n");
}

export function formatVerification(r: VerificationResult): string {
  const icon = { pass: chalk.green("PASS"), fail: chalk.red("FAIL"), warn: chalk.yellow("WARN"), skip: chalk.dim("SKIP") };
  const lines = [chalk.bold(`${r.protocol.toUpperCase()} integration, ${r.stage}`), ""];
  for (const c of r.checks) {
    lines.push(`  ${icon[c.status]} ${c.title}: ${c.detail}`);
    if (c.status === "fail" && (c.fixSide || c.fix))
      lines.push(chalk.dim(`       Fix${c.fixSide ? ` (${c.fixSide})` : ""}: ${c.fix ?? "see detail"}`));
  }
  lines.push("");
  const colour = r.verdict === "broken" ? chalk.red : r.verdict === "incomplete" ? chalk.yellow : chalk.green;
  lines.push(colour(`Verdict: ${r.verdict} (${r.counts.pass} pass, ${r.counts.fail} fail, ${r.counts.warn} warn)`));
  for (const n of r.next) lines.push(chalk.dim(`  Next: ${n}`));
  return lines.join("\n");
}

/** `sso-auditor plan`: offline, no API key. Exit 0 when ready, 2 when not, 1 on error. */
export async function runPlan(opts: PlanOptions, io: SetupIO): Promise<number> {
  const session = createSession({ mask: false });
  const r = await executeTool(
    "plan_integration",
    compact({
      idp: opts.idp,
      protocol: opts.protocol,
      app_name: opts.name,
      sp_entity_id: opts.entityId,
      acs_url: opts.acsUrl,
      sign_on_url: opts.signOnUrl,
      name_id_format: opts.nameIdFormat,
      attributes: opts.attribute,
      redirect_uris: opts.redirectUri,
      app_type: opts.appType,
      sp_metadata_path: abs(opts.spMetadata),
    }),
    { session },
  );
  if (!r.success) {
    io.err(chalk.red(`Error: ${r.error}`));
    return 1;
  }
  const data = r.data as IntegrationPlan | { available: { idp: string; protocol: string; title: string }[] };
  if ("available" in data) {
    if (opts.json) io.out(JSON.stringify(data, null, 2));
    else io.out(["Covered integrations (pass --idp and --protocol):", ...data.available.map((a) => `  ${a.idp} ${a.protocol}  ${a.title}`)].join("\n"));
    return 0;
  }
  io.out(opts.json ? JSON.stringify(data, null, 2) : formatPlan(data));
  return data.ready ? 0 : 2;
}

/** `sso-auditor verify`: offline, no API key. Exit 0 unless the verdict is broken (2) or an error (1). */
export async function runVerify(opts: VerifyOptions, io: SetupIO): Promise<number> {
  const session = createSession({ mask: false });
  const r = await executeTool(
    "verify_integration",
    compact({
      protocol: opts.protocol,
      idp: opts.idp,
      sp_entity_id: opts.entityId,
      acs_url: opts.acsUrl,
      name_id_format: opts.nameIdFormat,
      client_id: opts.clientId,
      issuer: opts.issuer,
      idp_metadata_path: abs(opts.idpMetadata),
      sp_metadata_path: abs(opts.spMetadata),
      saml_response_path: abs(opts.samlResponse),
      discovery_path: abs(opts.discovery),
      id_token_path: abs(opts.idToken),
    }),
    { session },
  );
  if (!r.success) {
    io.err(chalk.red(`Error: ${r.error}`));
    return 1;
  }
  const data = r.data as VerificationResult;
  io.out(opts.json ? JSON.stringify(data, null, 2) : formatVerification(data));
  return data.verdict === "broken" ? 2 : 0;
}
