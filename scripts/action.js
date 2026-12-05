#!/usr/bin/env node
// Entry point for the GitHub Action. Reads its inputs from the environment,
// writes a summary to the job page, and sets the exit code.
import { appendFileSync } from "node:fs";
import { scan } from "../lib/scan.js";

const LEVELS = ["high", "medium", "low"];
const url = process.env.SITERISK_URL;
const failOn = (process.env.SITERISK_FAIL_ON || "high").toLowerCase();
const deep = process.env.SITERISK_DEEP === "true";

if (!url) fail("The url input is required.");
if (!["none", ...LEVELS].includes(failOn)) fail(`Unknown fail-on level "${failOn}". Use high, medium, low or none.`);

function fail(message) {
  console.error(`::error::${message}`);
  process.exit(2);
}

/** Scan results come from someone else's server, so keep them from being read as Markdown or HTML. */
export function escapeCell(text) {
  return String(text).replace(/[\r\n]+/g, " ").replace(/[\\`*_{}[\]()#+!|<>~-]/g, "\\$&").replace(/&/g, "&amp;");
}

export function summary(result) {
  const icon = { high: "🔴", medium: "🟠", low: "🔵", info: "⚪" };
  const rows = result.findings.map((f) => `| ${icon[f.severity]} ${f.severity} | ${escapeCell(f.title)} | ${escapeCell(f.fix)} |`);
  return [
    `## siterisk: grade ${result.grade} (${result.points}/100)`,
    "",
    `Scanned ${escapeCell(result.url)}`,
    "",
    ...(rows.length ? ["| Severity | Finding | Fix |", "|---|---|---|", ...rows] : ["No problems found."]),
    "",
  ].join("\n");
}

if (url) {
  try {
    const result = await scan(url, { deep });
    console.log(`Grade ${result.grade} (${result.points}/100), ${result.findings.length} findings`);
    for (const f of result.findings) console.log(`  ${f.severity.toUpperCase().padEnd(6)} ${f.title}`);
    if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary(result));
    if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `grade=${result.grade}\npoints=${result.points}\n`);
    const limit = LEVELS.indexOf(failOn);
    const failed = failOn !== "none" && result.findings.some((f) => LEVELS.includes(f.severity) && LEVELS.indexOf(f.severity) <= limit);
    if (failed) console.error(`::error::siterisk found problems at "${failOn}" severity or worse.`);
    process.exit(failed ? 1 : 0);
  } catch (error) {
    fail(`Could not scan the site: ${error.cause?.code || error.message}`);
  }
}
