#!/usr/bin/env node
import { config } from "dotenv";
config({ override: true }); // override shell-level empty vars with .env values

import { Command } from "commander";
import chalk from "chalk";
import { runAudit, type AuditOptions } from "./cli.js";
import { printProgress, clearProgress } from "./output/formatter.js";
import { runPlan, runVerify } from "./setup-commands.js";

const program = new Command();

program
  .name("sso-auditor")
  .description("Set up SSO integrations and diagnose them when they break (SAML, OIDC)")
  .version("0.1.0");

program
  .command("audit")
  .description(
    "Audit an SSO artifact (SAML assertion, JWT, metadata, error code, HAR capture or error screenshot). " +
      "Files are read locally; Claude sees only artifact ids and masked summaries (a --image screenshot is sent as-is), " +
      "and the report printed here shows real values."
  )
  .option("-i, --input <file>",    "Path to the artifact file (read locally, never sent to Claude)")
  .option("-t, --text <text>",     "Artifact as a raw string (kept locally like a file)")
  .option("--idp-metadata <file>", "Path to IdP metadata XML (improves diagnosis)")
  .option("--sp-metadata <file>",  "Path to SP metadata XML (improves diagnosis)")
  .option("--har <file>",          "Path to a browser HAR capture; only the sign-in parts are extracted, locally")
  .option("--image <file>",        "Screenshot of the error (PNG, JPEG, GIF or WebP, max 3.75 MB); sent to Claude unmasked")
  .option("--issuer <url>",        "Expected OIDC issuer URL (optional)")
  .option("--audience <value>",    "Expected OIDC audience (optional)")
  .option("--no-mask",             "Send personal values to Claude unmasked (masking is on by default)")
  .option("--json",                "Output raw JSON report instead of formatted text")
  .action(async (options: AuditOptions) => {
    // ── API key check ────────────────────────────────────────────────────
    if (!process.env["ANTHROPIC_API_KEY"]) {
      console.error(chalk.red("Error: ANTHROPIC_API_KEY is not set."));
      console.error(chalk.dim("Copy .env.example to .env and add your key."));
      process.exit(1);
    }

    const code = await runAudit(options, {
      out: (s) => {
        clearProgress();
        console.log("");
        console.log(s);
      },
      err: (s) => {
        clearProgress();
        console.error(s);
      },
      onPrepared: (input) => {
        if (options.json) return; // keep stdout pure JSON
        console.log(chalk.cyan("\n  SSO Integration Agent: audit"));
        for (const a of input.artifacts) console.log(chalk.dim(`  Detected: ${a.type.replace(/_/g, " ")}`));
        if (input.har.length > 0) console.log(chalk.dim("  HAR capture: sign-in parts extracted locally"));
        if (input.image) console.log(chalk.dim("  Screenshot attached"));
        if (!input.session.maskingEnabled) console.log(chalk.dim("  Masking: off"));
        console.log("");
      },
      progress: options.json ? {} : {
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
      },
    });
    if (code !== 0) process.exit(code);
  });

const collect = (v: string, prev: string[] = []) => [...prev, v];
const setupIO = { out: (s: string) => console.log(s), err: (s: string) => console.error(s) };

program
  .command("plan")
  .description(
    "Write the setup runbook for connecting an app to an IdP (offline, no API key). " +
      "Checks the app's values first. Exit code 0 when ready, 2 when values are missing or wrong."
  )
  .option("--idp <idp>",               "entra, okta or google (omit both --idp and --protocol to list what's covered)")
  .option("--protocol <protocol>",     "saml or oidc")
  .option("--name <name>",             "App name in the IdP console")
  .option("--sp-metadata <file>",      "SAML: the app's SP metadata XML (fills entity ID, ACS URL, NameID format)")
  .option("--entity-id <id>",          "SAML: SP entity ID")
  .option("--acs-url <url>",           "SAML: Assertion Consumer Service URL")
  .option("--sign-on-url <url>",       "SAML: sign-on URL")
  .option("--name-id-format <format>", "SAML: emailAddress, persistent, transient, unspecified or a URN")
  .option("--attribute <name>",        "Attribute or claim the app needs (repeatable)", collect)
  .option("--redirect-uri <uri>",      "OIDC: redirect URI (repeatable)", collect)
  .option("--app-type <type>",         "OIDC: web, spa or native (default web)")
  .option("--json",                    "Output the plan as JSON")
  .action(async (options) => {
    process.exitCode = await runPlan(options, setupIO);
  });

program
  .command("verify")
  .description(
    "Check an integration before or after the first sign-in (offline, no API key). " +
      "Exit code 2 when a check fails."
  )
  .requiredOption("--protocol <protocol>", "saml or oidc")
  .option("--idp <idp>",                   "entra, okta, google, adfs or ping")
  .option("--idp-metadata <file>",         "SAML: IdP metadata XML")
  .option("--sp-metadata <file>",          "SAML: SP metadata XML")
  .option("--saml-response <file>",        "SAML: response from a test sign-in (XML or base64)")
  .option("--entity-id <id>",              "SAML: the SP entity ID the app uses")
  .option("--acs-url <url>",               "SAML: the app's ACS URL")
  .option("--name-id-format <format>",     "SAML: NameID format the app expects")
  .option("--discovery <file>",            "OIDC: saved .well-known/openid-configuration JSON")
  .option("--id-token <file>",             "OIDC: ID token from a test sign-in")
  .option("--client-id <id>",              "OIDC: the app's client ID")
  .option("--issuer <url>",                "OIDC: the issuer the app is configured with")
  .option("--json",                        "Output the result as JSON")
  .action(async (options) => {
    process.exitCode = await runVerify(options, setupIO);
  });

program.parseAsync(process.argv).catch((err) => {
  console.error(chalk.red("Fatal:"), err instanceof Error ? err.message : String(err));
  process.exit(1);
});
