import { test } from "node:test";
import assert from "node:assert/strict";
import { plan, fixFor, allFixes, HOSTS } from "../lib/fixes.js";
import { runChecks } from "../lib/checks.js";

const bare = runChecks({ url: "https://site.test/", finalUrl: "https://site.test/", headers: { "x-powered-by": "Express" }, cookies: ["session=1"], html: "", httpUpgrade: true, securityTxt: false });

test("the plan separates safe headers, the trial policy and findings that need a person", () => {
  const { headers, trial, manual } = plan(bare);
  assert.deepEqual(headers.map(([name]) => name).sort(), ["Permissions-Policy", "Referrer-Policy", "Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options"]);
  assert.deepEqual(trial, [["Content-Security-Policy-Report-Only", "default-src 'self'"]]);
  assert.ok(manual.some((f) => f.id === "powered-by") && manual.some((f) => f.id.startsWith("cookie-")));
  assert.ok(!manual.some((f) => f.severity === "info"));
});

test("a content security policy is never switched on outright", () => {
  for (const host of Object.keys(HOSTS)) {
    const { config } = fixFor(bare, host);
    assert.ok(config.includes("Content-Security-Policy-Report-Only"), host);
    assert.ok(!/Content-Security-Policy["':\s]/.test(config.replaceAll("Content-Security-Policy-Report-Only", "")), host);
  }
});

test("applying the generated headers clears the findings they claim to fix", () => {
  const { headers } = plan(bare);
  const fixed = runChecks({ url: "https://site.test/", finalUrl: "https://site.test/", headers: { "x-powered-by": "Express", ...Object.fromEntries(headers.map(([n, v]) => [n.toLowerCase(), v])) }, cookies: ["session=1"], html: "", httpUpgrade: true, securityTxt: false });
  const still = new Set(fixed.map((f) => f.id));
  for (const id of ["no-hsts", "clickjacking", "no-nosniff", "no-referrer-policy", "no-permissions-policy"]) assert.ok(!still.has(id), id);
  assert.ok(still.has("no-csp"), "the trial policy does not count as a fix");
});

test("each host gets its own format", () => {
  assert.match(fixFor(bare, "pages").config, /^\/\*\n  [A-Za-z-]+: /);
  const vercel = JSON.parse(fixFor(bare, "vercel").config);
  assert.equal(vercel.headers[0].source, "/(.*)");
  assert.ok(vercel.headers[0].headers.some((h) => h.key === "X-Content-Type-Options" && h.value === "nosniff"));
  assert.match(fixFor(bare, "nginx").config, /^add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;$/m);
  assert.match(fixFor(bare, "apache").config, /^  Header always set X-Frame-Options "SAMEORIGIN"$/m);
});

test("a clean site needs no settings, and an unknown host is refused", () => {
  assert.deepEqual(fixFor([], "pages"), { config: "", fixed: 0, trial: false, manual: [] });
  assert.throws(() => fixFor(bare, "iis"), /Unknown host/);
  assert.throws(() => fixFor(bare, "constructor"), /Unknown host/);
});

test("the count of fixed findings matches the findings, not the headers", () => {
  const findings = [{ id: "no-hsts", severity: "medium" }, { id: "weak-hsts", severity: "low" }, { id: "no-nosniff", severity: "low" }];
  const fix = fixFor(findings, "nginx");
  assert.equal(fix.fixed, 3);
  assert.equal(fix.config.split("\n").length, 2, "two findings share one header");
});

test("allFixes gives every host, or null when there is nothing to add", () => {
  const all = allFixes(bare);
  assert.deepEqual(Object.keys(all), Object.keys(HOSTS));
  assert.equal(all.nginx.config, fixFor(bare, "nginx").config);
  assert.equal(allFixes([]), null);
  assert.equal(allFixes([{ id: "cookie-not-secure", severity: "low" }]), null);
});
