#!/usr/bin/env node
import { scan } from "../lib/scan.js";
import { fixFor, HOSTS } from "../lib/fixes.js";
import { describeEmail } from "../lib/checks.js";

const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith("-")));
const VALUE_FLAGS = ["--fail-on", "--fix-for"];
const target = args.find((a, i) => !a.startsWith("-") && !VALUE_FLAGS.includes(args[i - 1]));

const HELP = `siterisk: scan a website for common security risks

Usage
  siterisk <url> [options]

Options
  --deep        Also look for files that should never be public (.git, .env, ...).
                Only use this on sites you own or have permission to test.
  --json        Print the result as JSON.
  --fail-on <level>   Exit with code 1 if a finding of this level or worse
                      exists: high (default), medium, low, none.
  --fix-for <host>    After the report, print the settings that fix the header
                      findings, ready to paste: pages (Cloudflare Pages or
                      Netlify), vercel, nginx, apache.
  --no-email    Skip the email spoofing check (SPF and DMARC lookups).
  -h, --help    Show this help.

Examples
  siterisk example.com
  siterisk https://staging.example.com --deep --fail-on medium
  siterisk example.com --fix-for pages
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

const fixHost = args.includes("--fix-for") ? args[args.indexOf("--fix-for") + 1] : null;
if (fixHost !== null && !Object.hasOwn(HOSTS, fixHost)) {
  console.error(`Unknown --fix-for host "${fixHost ?? ""}". Use one of: ${Object.keys(HOSTS).join(", ")}.`);
  process.exit(2);
}

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code, text) => (color ? `\x1b[${code}m${text}\x1b[0m` : text);
const STYLE = { high: (t) => paint("1;31", t), medium: (t) => paint("33", t), low: (t) => paint("36", t), info: (t) => paint("2", t) };
const GRADE = { A: "1;32", B: "32", C: "33", D: "31", F: "1;31" };

try {
  const result = await scan(target, { deep: flags.has("--deep"), email: !flags.has("--no-email") });

  if (flags.has("--json")) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`\n  ${paint("1", result.url)}`);
    console.log(`  Grade ${paint(GRADE[result.grade], result.grade)}  ${paint("2", `${result.points}/100`)}\n`);
    if (!flags.has("--no-email") && result.email) console.log(`  ${paint("2", `Email: ${describeEmail(result.email).text}`)}\n`);
    if (!result.findings.length) console.log("  No problems found.\n");
    for (const f of result.findings) {
      console.log(`  ${STYLE[f.severity](f.severity.toUpperCase().padEnd(6))} ${f.title}`);
      console.log(`         ${paint("2", f.detail)}`);
      console.log(`         Fix: ${f.fix}\n`);
    }
    const count = (level) => result.findings.filter((f) => f.severity === level).length;
    console.log(`  ${count("high")} high, ${count("medium")} medium, ${count("low")} low, ${count("info")} info\n`);
    if (fixHost) {
      const fix = fixFor(result.findings, fixHost);
      if (!fix.config) console.log("  No header settings to add.\n");
      else {
        console.log(`  ${paint("1", `Settings for ${HOSTS[fixHost]}`)}`);
        console.log(`  ${paint("2", `Adding these fixes ${fix.fixed} of the findings above.`)}\n`);
        console.log(fix.config.replace(/^/gm, "    ") + "\n");
        if (fix.trial) console.log(`  ${paint("2", "The Content-Security-Policy is in report-only mode: it blocks nothing yet. Check the browser console for what it would block, adjust it, then rename the header to Content-Security-Policy.")}\n`);
      }
      if (fix.manual.length) console.log(`  ${paint("2", `${fix.manual.length} finding${fix.manual.length === 1 ? " needs" : "s need"} a change that a settings file cannot make. See the Fix line under each.`)}\n`);
    }
  }

  const limit = LEVELS.indexOf(failOn);
  const failed = failOn !== "none" && result.findings.some((f) => LEVELS.indexOf(f.severity) !== -1 && LEVELS.indexOf(f.severity) <= limit);
  process.exit(failed ? 1 : 0);
} catch (error) {
  const reason = error?.cause?.code || error?.name === "TimeoutError" ? `${error.cause?.code || "timed out"}` : error.message;
  console.error(`Could not scan ${target}: ${reason}`);
  process.exit(2);
}
