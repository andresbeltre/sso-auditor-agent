import chalk from "chalk";
import type { DiagnosisReport, DiagnosisIssue, Severity } from "../agent/types.js";

// ── Severity styles ───────────────────────────────────────────────────────────

const SEVERITY_STYLE: Record<Severity, (s: string) => string> = {
  CRITICAL: (s) => chalk.bgRed.white.bold(` ${s} `),
  HIGH:     (s) => chalk.red.bold(`[${s}]`),
  MEDIUM:   (s) => chalk.yellow.bold(`[${s}]`),
  LOW:      (s) => chalk.dim(`[${s}]`),
};

const SEVERITY_ICON: Record<Severity, string> = {
  CRITICAL: "✖",
  HIGH:     "●",
  MEDIUM:   "◐",
  LOW:      "○",
};

const SYSTEM_STYLE: Record<string, string> = {
  idp:     chalk.cyan("IdP"),
  sp:      chalk.magenta("SP"),
  config:  chalk.yellow("Config"),
  network: chalk.blue("Network"),
  unknown: chalk.dim("Unknown"),
};

// ── Helpers ───────────────────────────────────────────────────────────────────

const HR = chalk.dim("─".repeat(56));
const BOLD_HR = chalk.dim("━".repeat(56));

function severityBadge(s: Severity): string {
  return SEVERITY_STYLE[s](s);
}

function issueBlock(issue: DiagnosisIssue, index: number): string {
  const icon = SEVERITY_ICON[issue.severity];
  const badge = severityBadge(issue.severity);
  const system = SYSTEM_STYLE[issue.affectedSystem] ?? chalk.dim(issue.affectedSystem);

  const lines: string[] = [
    "",
    `  ${icon} ${badge} ${chalk.bold(issue.title)}`,
    `    ${chalk.dim(issue.detail)}`,
    `    ${chalk.dim("Affects:")} ${system}`,
  ];

  if (issue.remediation.length > 0) {
    lines.push(`    ${chalk.green("Fix:")}`);
    issue.remediation.forEach((step, i) => {
      lines.push(`      ${chalk.green(`${i + 1}.`)} ${step}`);
    });
  }

  // Separator between issues (not after the last one)
  lines.push(`  ${HR}`);

  return lines.join("\n");
}

// ── Public API ────────────────────────────────────────────────────────────────

/** Render a DiagnosisReport as formatted terminal output */
export function formatReport(report: DiagnosisReport, iterations: number): string {
  const lines: string[] = [];

  // ── Header ─────────────────────────────────────────────────────────────
  lines.push("");
  lines.push(chalk.cyan.bold("  SSO AUDITOR — DIAGNOSIS REPORT"));
  lines.push(`  ${BOLD_HR}`);

  // ── Meta ───────────────────────────────────────────────────────────────
  const protocol = report.protocol === "unknown" ? "—" : report.protocol.toUpperCase();
  lines.push(`  ${chalk.dim("Protocol:")}  ${chalk.bold(protocol)}`);
  lines.push("");
  lines.push(`  ${chalk.dim("Summary:")}`);

  // Wrap summary at 60 chars
  const summaryWords = report.summary.split(" ");
  let currentLine = "  ";
  for (const word of summaryWords) {
    if ((currentLine + word).length > 62) {
      lines.push(currentLine.trimEnd());
      currentLine = "    " + word + " ";
    } else {
      currentLine += word + " ";
    }
  }
  if (currentLine.trim()) lines.push(currentLine.trimEnd());

  lines.push(`  ${BOLD_HR}`);

  // ── Issue count summary ────────────────────────────────────────────────
  if (report.issues.length === 0) {
    lines.push("");
    lines.push(`  ${chalk.green.bold("✓ No issues found.")}`);
    lines.push("");
  } else {
    const counts: Partial<Record<Severity, number>> = {};
    for (const issue of report.issues) {
      counts[issue.severity] = (counts[issue.severity] ?? 0) + 1;
    }

    const countParts = (["CRITICAL", "HIGH", "MEDIUM", "LOW"] as Severity[])
      .filter((s) => counts[s])
      .map((s) => `${severityBadge(s)} ×${counts[s]}`);

    lines.push(`  ${chalk.bold(`${report.issues.length} ISSUE${report.issues.length === 1 ? "" : "S"} FOUND`)}  ${countParts.join("  ")}`);
    lines.push(`  ${BOLD_HR}`);

    // ── Issues ─────────────────────────────────────────────────────────
    for (let i = 0; i < report.issues.length; i++) {
      lines.push(issueBlock(report.issues[i]!, i));
    }
  }

  // ── Footer ─────────────────────────────────────────────────────────────
  lines.push(`  ${BOLD_HR}`);
  if (report.toolCallsUsed.length > 0) {
    const uniqueTools = [...new Set(report.toolCallsUsed)];
    lines.push(`  ${chalk.dim("Tools used:")} ${chalk.dim(uniqueTools.join(" → "))}`);
  }
  lines.push(`  ${chalk.dim(`Iterations: ${iterations}`)}`);
  lines.push("");

  return lines.join("\n");
}

/** Render a DiagnosisReport as compact JSON */
export function formatJson(report: DiagnosisReport): string {
  return JSON.stringify(report, null, 2);
}

/** Print a spinner-style progress line (overwrites in TTY, appends in non-TTY) */
export function printProgress(message: string): void {
  if (process.stdout.isTTY) {
    process.stdout.write(`\r${chalk.dim("  " + message.padEnd(60))}`);
  } else {
    console.log(chalk.dim(`  ${message}`));
  }
}

/** Clear the progress line (TTY only) */
export function clearProgress(): void {
  if (process.stdout.isTTY) {
    process.stdout.write("\r" + " ".repeat(64) + "\r");
  }
}
