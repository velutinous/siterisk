#!/usr/bin/env node
import { scan } from "../lib/scan.js";

const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith("-")));
const target = args.find((a) => !a.startsWith("-"));

const HELP = `siterisk: scan a website for common security risks

Usage
  siterisk <url> [options]

Options
  --deep        Also look for files that should never be public (.git, .env, ...).
                Only use this on sites you own or have permission to test.
  --json        Print the result as JSON.
  --fail-on <level>   Exit with code 1 if a finding of this level or worse
                      exists: high (default), medium, low, none.
  -h, --help    Show this help.

Examples
  siterisk example.com
  siterisk https://staging.example.com --deep --fail-on medium
`;

if (!target || flags.has("-h") || flags.has("--help")) {
  console.log(HELP);
  process.exit(target ? 0 : 1);
}

const failOn = args.includes("--fail-on") ? args[args.indexOf("--fail-on") + 1] : "high";
const LEVELS = ["high", "medium", "low"];
if (!["none", ...LEVELS].includes(failOn)) {
  console.error(`Unknown --fail-on level "${failOn}". Use high, medium, low or none.`);
  process.exit(2);
}

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code, text) => (color ? `\x1b[${code}m${text}\x1b[0m` : text);
const STYLE = { high: (t) => paint("1;31", t), medium: (t) => paint("33", t), low: (t) => paint("36", t), info: (t) => paint("2", t) };
const GRADE = { A: "1;32", B: "32", C: "33", D: "31", F: "1;31" };

try {
  const result = await scan(target, { deep: flags.has("--deep") });

  if (flags.has("--json")) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`\n  ${paint("1", result.url)}`);
    console.log(`  Grade ${paint(GRADE[result.grade], result.grade)}  ${paint("2", `${result.points}/100`)}\n`);
    if (!result.findings.length) console.log("  No problems found.\n");
    for (const f of result.findings) {
      console.log(`  ${STYLE[f.severity](f.severity.toUpperCase().padEnd(6))} ${f.title}`);
      console.log(`         ${paint("2", f.detail)}`);
      console.log(`         Fix: ${f.fix}\n`);
    }
    const count = (level) => result.findings.filter((f) => f.severity === level).length;
    console.log(`  ${count("high")} high, ${count("medium")} medium, ${count("low")} low, ${count("info")} info\n`);
  }

  const limit = LEVELS.indexOf(failOn);
  const failed = failOn !== "none" && result.findings.some((f) => LEVELS.indexOf(f.severity) !== -1 && LEVELS.indexOf(f.severity) <= limit);
  process.exit(failed ? 1 : 0);
} catch (error) {
  const reason = error?.cause?.code || error?.name === "TimeoutError" ? `${error.cause?.code || "timed out"}` : error.message;
  console.error(`Could not scan ${target}: ${reason}`);
  process.exit(2);
}
