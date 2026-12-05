import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawnSync, spawn } from "node:child_process";
import { join } from "node:path";
import { collect, scan, normalizeUrl } from "../lib/scan.js";

let server, base, leaky, leakyBase;
const SPA = "<html><body>app shell</body></html>";

before(async () => {
  server = http.createServer((req, res) => {
    if (req.url.startsWith("/leaky")) {
      res.writeHead(200, { "Content-Type": "text/html", "Set-Cookie": ["session=abc; Path=/", "theme=dark; SameSite=Lax"], "X-Powered-By": "Express" });
      return res.end('<html><form action="http://x.test/login"></form></html>');
    }
    // Everything else behaves like a single-page app: any path returns the shell with a 200.
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(SPA);
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${server.address().port}`;

  leaky = http.createServer((req, res) => {
    if (req.url === "/.git/HEAD") return res.end("ref: refs/heads/main\n");
    if (req.url === "/.env") return res.end("DB_PASSWORD=hunter2\nAPI_KEY=abc\n");
    if (req.url === "/") return res.writeHead(200, { "Content-Type": "text/html" }).end("<html></html>");
    res.writeHead(404).end("not found");
  });
  await new Promise((r) => leaky.listen(0, "127.0.0.1", r));
  leakyBase = `http://127.0.0.1:${leaky.address().port}`;
});
after(() => {
  server.close();
  leaky.close();
});

test("normalizes addresses", () => {
  assert.equal(normalizeUrl("example.com").href, "https://example.com/");
  assert.equal(normalizeUrl("http://example.com/a").href, "http://example.com/a");
  assert.throws(() => normalizeUrl(""));
  assert.throws(() => normalizeUrl("ftp://example.com"));
});

test("collects headers, cookies and page source", async () => {
  const s = await collect(`${base}/leaky/`);
  assert.equal(s.status, 200);
  assert.equal(s.headers["x-powered-by"], "Express");
  assert.equal(s.cookies.length, 2);
  assert.match(s.html, /<form/);
  assert.deepEqual(s.exposed, [], "deep probes do not run unless asked");
});

test("--deep finds exposed files", async () => {
  const s = await collect(`${leakyBase}/`, { deep: true });
  assert.deepEqual(s.exposed.map((e) => e.path), ["/.git/HEAD", "/.env"]);
  assert.deepEqual((await collect(`${leakyBase}/`)).exposed, [], "and only when asked");
});

test("a single-page app's catch-all 200 is not a false alarm", async () => {
  const result = await scan(`${base}/`, { deep: true });
  assert.ok(!result.findings.some((f) => f.id === "exposed-file"));
});

test("scan returns a grade and sorted findings", async () => {
  const result = await scan(`${base}/leaky/`);
  assert.equal(result.grade, "F");
  const found = result.findings.map((f) => f.id);
  for (const id of ["no-https", "form-http", "powered-by", "cookie-not-httponly"]) assert.ok(found.includes(id), id);
});

const cli = join(import.meta.dirname, "..", "bin", "siterisk.js");
const runCli = (...args) =>
  new Promise((resolve) => {
    const child = spawn(process.execPath, [cli, ...args], { env: { ...process.env, NO_COLOR: "1" } });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    child.on("close", (status) => resolve({ status, out }));
  });

test("CLI prints a report and exits 1 on high findings", async () => {
  const r = await runCli(`${base}/leaky/`);
  assert.equal(r.status, 1);
  assert.match(r.out, /Grade F/);
  assert.match(r.out, /HIGH\s+The site is served over plain HTTP/);
  assert.match(r.out, /Fix: /);
});

test("CLI --json and --fail-on none", async () => {
  const r = await runCli(`${base}/leaky/`, "--json", "--fail-on", "none");
  assert.equal(r.status, 0);
  const parsed = JSON.parse(r.out);
  assert.equal(parsed.grade, "F");
  assert.ok(Array.isArray(parsed.findings));
});

test("CLI reports unreachable sites and bad usage", async () => {
  const dead = await runCli("http://127.0.0.1:1/");
  assert.equal(dead.status, 2);
  assert.match(dead.out, /Could not scan/);
  assert.equal(spawnSync(process.execPath, [cli]).status, 1);
  assert.equal((await runCli(`${base}/`, "--fail-on", "banana")).status, 2);
});
