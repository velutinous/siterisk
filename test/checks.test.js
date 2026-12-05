import { test } from "node:test";
import assert from "node:assert/strict";
import { runChecks, score, parseCookie } from "../lib/checks.js";

const GOOD_HEADERS = {
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=()",
};
const good = (extra = {}) => ({ url: "https://site.test/", finalUrl: "https://site.test/", headers: { ...GOOD_HEADERS }, cookies: [], html: "<html></html>", httpUpgrade: true, tls: { daysLeft: 60, protocol: "TLSv1.3" }, securityTxt: true, ...extra });
const ids = (snapshot) => runChecks(snapshot).map((f) => f.id);

test("a well configured site is clean and gets an A", () => {
  const findings = runChecks(good());
  assert.deepEqual(findings, []);
  assert.deepEqual(score(findings), { points: 100, grade: "A" });
});

test("a bare site gets the expected findings and a poor grade", () => {
  const found = ids(good({ headers: {}, httpUpgrade: false, securityTxt: false }));
  for (const id of ["no-https-redirect", "no-hsts", "no-csp", "clickjacking", "no-nosniff", "no-referrer-policy", "no-permissions-policy", "no-security-txt"]) {
    assert.ok(found.includes(id), id);
  }
  assert.ok(["D", "F"].includes(score(runChecks(good({ headers: {}, httpUpgrade: false }))).grade));
});

test("plain HTTP is the headline finding", () => {
  const findings = runChecks({ url: "http://site.test/", finalUrl: "http://site.test/", headers: {}, html: '<input type="password">' });
  assert.equal(findings[0].severity, "high");
  assert.ok(findings.some((f) => f.id === "no-https"));
  assert.ok(findings.some((f) => f.id === "password-http"));
  assert.ok(!findings.some((f) => f.id === "no-hsts"), "HSTS is meaningless without HTTPS");
});

test("transport details", () => {
  assert.ok(ids(good({ headers: { ...GOOD_HEADERS, "strict-transport-security": "max-age=300" } })).includes("weak-hsts"));
  assert.ok(ids(good({ tls: { daysLeft: 5, protocol: "TLSv1.3" } })).includes("cert-expiring"));
  assert.ok(ids(good({ tls: { daysLeft: -2, protocol: "TLSv1.3" } })).includes("cert-expired"));
  assert.ok(ids(good({ tls: { daysLeft: 90, protocol: "TLSv1.1" } })).includes("old-tls"));
  assert.ok(!ids(good({ httpUpgrade: null, tls: null })).length, "unknowns are not reported as problems");
});

test("content security policy quality", () => {
  const csp = (value) => ids(good({ headers: { ...GOOD_HEADERS, "content-security-policy": value } }));
  assert.ok(csp("script-src 'self' 'unsafe-inline'; frame-ancestors 'self'").includes("csp-unsafe-inline"));
  assert.ok(!csp("script-src 'self' 'unsafe-inline' 'nonce-abc'; frame-ancestors 'self'").includes("csp-unsafe-inline"));
  assert.ok(csp("script-src 'self' 'unsafe-eval'; frame-ancestors 'self'").includes("csp-unsafe-eval"));
  assert.ok(csp("default-src *; frame-ancestors 'self'").includes("csp-wildcard"));
  assert.ok(csp("default-src 'self'").includes("clickjacking"));
});

test("x-frame-options counts as clickjacking protection", () => {
  const headers = { ...GOOD_HEADERS, "content-security-policy": "default-src 'self'", "x-frame-options": "DENY" };
  assert.ok(!ids(good({ headers })).includes("clickjacking"));
});

test("information leaks and CORS", () => {
  const found = ids(good({ headers: { ...GOOD_HEADERS, server: "nginx/1.18.0", "x-powered-by": "PHP/7.4", "access-control-allow-origin": "*", "access-control-allow-credentials": "true" } }));
  assert.ok(found.includes("server-version") && found.includes("powered-by") && found.includes("cors-wildcard-credentials"));
  assert.deepEqual(ids(good({ headers: { ...GOOD_HEADERS, server: "cloudflare", "access-control-allow-origin": "*" } })), []);
});

test("cookies", () => {
  assert.deepEqual(parseCookie("sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"), { name: "sid", secure: true, httpOnly: true, sameSite: "lax" });
  assert.deepEqual(ids(good({ cookies: ["session=abc; Secure; HttpOnly; SameSite=Lax"] })), []);
  const bad = runChecks(good({ cookies: ["session=abc; Path=/"] }));
  assert.deepEqual(bad.map((f) => f.id).sort(), ["cookie-no-samesite", "cookie-not-httponly", "cookie-not-secure"]);
  assert.equal(bad.find((f) => f.id === "cookie-not-secure").severity, "medium");
  const theme = runChecks(good({ cookies: ["theme=dark; SameSite=Lax"] }));
  assert.deepEqual(theme.map((f) => [f.id, f.severity]), [["cookie-not-secure", "low"]]);
  assert.ok(ids(good({ cookies: ["x=1; SameSite=None"] })).includes("cookie-samesite-none"));
});

test("mixed content and forms", () => {
  const html = `<script src="http://cdn.test/a.js"></script><img src='http://img.test/a.png'><form action="http://site.test/login"></form><link rel="stylesheet" href=http://cdn.test/a.css>`;
  const found = runChecks(good({ html }));
  assert.match(found.find((f) => f.id === "mixed-active").detail, /^2 found/);
  assert.ok(found.some((f) => f.id === "mixed-passive"));
  assert.ok(found.some((f) => f.id === "form-http"));
});

test("clean markup is not flagged", () => {
  const html = `<!-- <script src="http://old.test/x.js"></script> --><script src="/app.js"></script><script src="https://site.test/b.js"></script><a href="http://other.test">link</a><img src="https://img.test/a.png"><script src="https://cdn.test/lib.js" integrity="sha384-abc" crossorigin="anonymous"></script>`;
  assert.deepEqual(ids(good({ html })), []);
});

test("third-party scripts without integrity", () => {
  const f = runChecks(good({ html: `<script src="https://cdn.test/a.js"></script><script src="//cdn.test/b.js" integrity="sha384-x"></script>` }));
  assert.deepEqual(f.map((x) => x.id), ["no-sri"]);
  assert.match(f[0].detail, /^1 of 2/);
});

test("exposed files are high severity", () => {
  const f = runChecks(good({ exposed: [{ path: "/.env", what: "An environment file is exposed." }] }));
  assert.equal(f[0].severity, "high");
  assert.match(f[0].title, /\/\.env/);
});

test("findings are sorted by severity and every one explains its fix", () => {
  const findings = runChecks({ url: "https://site.test/", headers: { server: "x/1" }, httpUpgrade: false, cookies: ["sid=1"], html: "" });
  const rank = { high: 0, medium: 1, low: 2, info: 3 };
  for (let i = 1; i < findings.length; i++) assert.ok(rank[findings[i - 1].severity] <= rank[findings[i].severity]);
  for (const f of findings) assert.ok(f.title && f.detail && f.fix && f.id, f.id);
});

test("grades", () => {
  const make = (...levels) => levels.map((severity) => ({ severity }));
  assert.equal(score(make("low", "low", "info")).grade, "A");
  assert.equal(score(make("medium", "medium")).grade, "B");
  assert.equal(score(make("high", "medium")).grade, "C");
  assert.equal(score(make("high", "high", "medium")).grade, "D");
  assert.deepEqual(score(make("high", "high", "high", "high", "high")), { points: 0, grade: "F" });
});
