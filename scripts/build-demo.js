#!/usr/bin/env node
// Scans a fixed list of well-known public sites and writes docs/reports.json for the demo page.
// Passive scans only: each site gets the same few requests a browser would make.
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { scan } from "../lib/scan.js";
import { describeEmail } from "../lib/checks.js";
import { allFixes } from "../lib/fixes.js";

const SITES = ["github.com", "cloudflare.com", "mozilla.org", "wikipedia.org", "nodejs.org", "stackoverflow.com", "bbc.co.uk", "example.com"];

const reports = [];
for (const site of SITES) {
  try {
    const result = await scan(site);
    reports.push({ site, ...result, emailStatus: describeEmail(result.email), fixes: allFixes(result.findings) });
    console.log(`${result.grade}  ${site}`);
  } catch (error) {
    console.error(`skipped ${site}: ${error.cause?.code || error.message}`);
  }
}
if (reports.length < 3) {
  console.error("Too few sites could be scanned. Keeping the existing reports.");
  process.exit(1);
}
writeFileSync(join(import.meta.dirname, "..", "docs", "reports.json"), JSON.stringify({ generated: new Date().toISOString(), reports }, null, 2) + "\n");
