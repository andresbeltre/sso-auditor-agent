#!/usr/bin/env node
import { config } from "dotenv";
config({ override: true }); // override shell-level empty vars with .env values

import { Command } from "commander";
import chalk from "chalk";
import Anthropic from "@anthropic-ai/sdk";
import { readFileSync } from "fs";
import { detectInputType } from "../parsers/detect.js";
import { runAgent } from "../agent/agent.js";
import { formatReport, formatJson, printProgress, clearProgress } from "../output/formatter.js";
import type { AgentInput } from "../agent/types.js";

const program = new Command();

program
  .name("sso-auditor")
  .description("AI agent for diagnosing SSO/SAML/OIDC misconfigurations")
  .version("0.1.0");

program
  .command("audit")
  .description("Audit an SSO artifact (SAML assertion, JWT, metadata, error code)")
  .option("-i, --input <file>",    "Path to file containing the artifact")
  .option("-t, --text <text>",     "Artifact as a raw string")
  .option("--idp-metadata <file>", "Path to IdP metadata XML (improves diagnosis)")
  .option("--sp-metadata <file>",  "Path to SP metadata XML (improves diagnosis)")
  .option("--issuer <url>",        "Expected OIDC issuer URL (optional)")
  .option("--audience <value>",    "Expected OIDC audience (optional)")
  .option("--json",                "Output raw JSON report instead of formatted text")
  .action(async (options: {
    input?: string;
    text?: string;
    idpMetadata?: string;
    spMetadata?: string;
    issuer?: string;
    audience?: string;
    json?: boolean;
  }) => {
    // ── API key check ────────────────────────────────────────────────────
    if (!process.env["ANTHROPIC_API_KEY"]) {
      console.error(chalk.red("Error: ANTHROPIC_API_KEY is not set."));
      console.error(chalk.dim("Copy .env.example to .env and add your key."));
      process.exit(1);
    }

    // ── Read main artifact ────────────────────────────────────────────────
    let raw: string;
    try {
      raw = options.input
        ? readFileSync(options.input, "utf-8").trim()
        : (options.text?.trim() ?? "");
    } catch (err) {
      console.error(chalk.red(`Error reading input file: ${String(err)}`));
      process.exit(1);
    }

    if (!raw) {
      console.error(chalk.red("Error: provide --input <file> or --text <artifact>"));
      process.exit(1);
    }

    // ── Read supplementary files ──────────────────────────────────────────
    const supplementary: AgentInput["supplementary"] = {};
    if (options.idpMetadata) {
      try {
        supplementary.idpMetadata = readFileSync(options.idpMetadata, "utf-8").trim();
      } catch {
        console.error(chalk.yellow(`Warning: could not read IdP metadata file: ${options.idpMetadata}`));
      }
    }
    if (options.spMetadata) {
      try {
        supplementary.spMetadata = readFileSync(options.spMetadata, "utf-8").trim();
      } catch {
        console.error(chalk.yellow(`Warning: could not read SP metadata file: ${options.spMetadata}`));
      }
    }
    if (options.issuer)   supplementary.expectedIssuer   = options.issuer;
    if (options.audience) supplementary.expectedAudience = options.audience;

    // ── Build agent input ─────────────────────────────────────────────────
    const detectedType = detectInputType(raw);
    const agentInput: AgentInput = {
      raw,
      type: detectedType,
      ...(Object.keys(supplementary).length ? { supplementary } : {}),
    };

    // ── Run agent with live progress ──────────────────────────────────────
    console.log(chalk.cyan("\n  SSO Auditor Agent"));
    console.log(chalk.dim(`  Detected: ${detectedType.replace(/_/g, " ")}`));
    console.log("");

    let state;
    try {
      state = await runAgent(agentInput, {
        onIteration: (n) => {
          if (n === 1) printProgress("Reasoning about artifact...");
        },
        onToolCall: (name) => {
          printProgress(`→ ${name.replace(/_/g, " ")}...`);
        },
        onToolResult: (name, success) => {
          const icon = success ? chalk.green("✓") : chalk.red("✗");
          if (process.stdout.isTTY) {
            clearProgress();
            console.log(`  ${icon} ${chalk.dim(name)}`);
          }
        },
      });
    } catch (err: unknown) {
      clearProgress();
      const message = err instanceof Error ? err.message : String(err);
      if (err instanceof Anthropic.AuthenticationError || err instanceof Anthropic.PermissionDeniedError) {
        console.error(chalk.red("\n  Error: API authentication failed. Check your ANTHROPIC_API_KEY.\n"));
      } else if (err instanceof Anthropic.BadRequestError && message.includes("credit balance")) {
        console.error(chalk.red("\n  Error: Anthropic API credit balance is empty."));
        console.error(chalk.dim("  Add credits at https://console.anthropic.com → Plans & Billing\n"));
      } else if (err instanceof Anthropic.NotFoundError) {
        console.error(chalk.red(`\n  Error: model not found. Check ANTHROPIC_MODEL (${process.env["ANTHROPIC_MODEL"] ?? "default"}).\n`));
      } else if (err instanceof Anthropic.RateLimitError) {
        console.error(chalk.red("\n  Error: rate limited by the Anthropic API. Wait a moment and retry.\n"));
      } else if (err instanceof Anthropic.APIConnectionError) {
        console.error(chalk.red("\n  Error: could not reach the Anthropic API. Check your network connection.\n"));
      } else if (err instanceof Anthropic.APIError) {
        console.error(chalk.red(`\n  API error ${err.status ?? ""}: ${message}\n`));
      } else {
        console.error(chalk.red(`\n  Agent error: ${message}\n`));
      }
      process.exit(1);
    }

    clearProgress();
    console.log("");

    // ── Output ────────────────────────────────────────────────────────────
    if (options.json) {
      console.log(formatJson(state.report!));
    } else {
      console.log(formatReport(state.report!, state.iterations));
    }
  });

program.parseAsync(process.argv).catch((err) => {
  console.error(chalk.red("Fatal:"), err instanceof Error ? err.message : String(err));
  process.exit(1);
});
