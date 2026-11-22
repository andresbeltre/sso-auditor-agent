import chalk from "chalk";
import Anthropic from "@anthropic-ai/sdk";
import { createSession } from "@sso-auditor/core";
import { runAgent, type AgentCallbacks, type AgentClient } from "./agent/agent.js";
import { InputError, prepareInputs, type InputOptions, type PreparedInput } from "./agent/inputs.js";
import { formatReport, formatJson } from "./output/formatter.js";

export interface AuditOptions extends InputOptions {
  json?: boolean;
  /** false with --no-mask. */
  mask: boolean;
}

export interface AuditIO {
  /** Injected in tests; defaults to a real Anthropic client. */
  client?: AgentClient;
  out: (s: string) => void;
  err: (s: string) => void;
  progress?: AgentCallbacks;
  /** Called after local inputs are prepared, before the first request. */
  onPrepared?: (input: PreparedInput) => void;
}

export const IMAGE_WARNING =
  "Warning: screenshots are not masked. The image is sent to Anthropic as-is; crop it to the error box so names, emails and tenant details stay out.";

export const NO_MASK_WARNING =
  "Warning: masking is off (--no-mask). Names, emails, user IDs, groups and IP addresses in tool results are sent to Anthropic unmasked.";

function apiErrorMessage(err: unknown): string[] {
  const message = err instanceof Error ? err.message : String(err);
  if (err instanceof Anthropic.AuthenticationError || err instanceof Anthropic.PermissionDeniedError) {
    return [chalk.red("\n  Error: API authentication failed. Check your ANTHROPIC_API_KEY.\n")];
  }
  if (err instanceof Anthropic.BadRequestError && message.includes("credit balance")) {
    return [
      chalk.red("\n  Error: Anthropic API credit balance is empty."),
      chalk.dim("  Add credits at https://console.anthropic.com → Plans & Billing\n"),
    ];
  }
  if (err instanceof Anthropic.NotFoundError) {
    return [chalk.red(`\n  Error: model not found. Check ANTHROPIC_MODEL (${process.env["ANTHROPIC_MODEL"] ?? "default"}).\n`)];
  }
  if (err instanceof Anthropic.RateLimitError) {
    return [chalk.red("\n  Error: rate limited by the Anthropic API. Wait a moment and retry.\n")];
  }
  if (err instanceof Anthropic.APIConnectionError) {
    return [chalk.red("\n  Error: could not reach the Anthropic API. Check your network connection.\n")];
  }
  if (err instanceof Anthropic.APIError) {
    return [chalk.red(`\n  API error ${err.status ?? ""}: ${message}\n`)];
  }
  return [chalk.red(`\n  Agent error: ${message}\n`)];
}

/**
 * One `sso-auditor audit` run. Loads every input into one local session, runs
 * the agent on artifact ids, and prints the report unmasked (real values appear
 * only in this terminal). Returns the process exit code.
 */
export async function runAudit(opts: AuditOptions, io: AuditIO): Promise<number> {
  // The CLI's opt-out is --no-mask; SSO_AUDITOR_MASK (the MCP server option) is not consulted.
  const session = createSession({ mask: opts.mask });
  if (!opts.mask) io.err(chalk.yellow(NO_MASK_WARNING));

  let input: PreparedInput;
  try {
    input = await prepareInputs(session, opts);
  } catch (err) {
    if (err instanceof InputError) {
      io.err(chalk.red(`Error: ${err.message}`));
      return 1;
    }
    throw err;
  }
  for (const w of input.warnings) io.err(chalk.yellow(`Warning: ${w}`));
  if (input.image) io.err(chalk.yellow(IMAGE_WARNING));
  io.onPrepared?.(input);

  let state;
  try {
    state = await runAgent(input, io.progress ?? {}, io.client ?? new Anthropic());
  } catch (err) {
    for (const line of apiErrorMessage(err)) io.err(line);
    return 1;
  }

  const report = session.unmaskDeep(state.report!);
  io.out(opts.json ? formatJson(report) : formatReport(report, state.iterations));
  return 0;
}
