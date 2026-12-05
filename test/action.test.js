import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

let server, base;
before(async () => {
  server = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html", "X-Powered-By": "<img src=x onerror=alert(1)> | **bold**" });
    res.end("<html></html>");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${server.address().port}/`;
});
after(() => server.close());

const script = join(import.meta.dirname, "..", "scripts", "action.js");
function run(env) {
  const dir = mkdtempSync(join(tmpdir(), "siterisk-"));
  const files = { GITHUB_STEP_SUMMARY: join(dir, "summary.md"), GITHUB_OUTPUT: join(dir, "output.txt") };
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [script], { env: { PATH: process.env.PATH, ...files, ...env } });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    child.on("close", (status) => {
      const read = (f) => { try { return readFileSync(f, "utf8"); } catch { return ""; } };
      resolve({ status, out, summary: read(files.GITHUB_STEP_SUMMARY), output: read(files.GITHUB_OUTPUT) });
    });
  });
}

test("fails the job on high findings and writes a summary and outputs", async () => {
  const r = await run({ SITERISK_URL: base });
  assert.equal(r.status, 1);
  assert.match(r.summary, /## siterisk: grade [A-F]/);
  assert.match(r.summary, /\| Severity \| Finding \| Fix \|/);
  assert.match(r.output, /^grade=[A-F]\npoints=\d+\n$/);
});

test("fail-on none always passes", async () => {
  assert.equal((await run({ SITERISK_URL: base, SITERISK_FAIL_ON: "none" })).status, 0);
});

test("text from the scanned site cannot inject markup into the summary", async () => {
  const { summary } = await run({ SITERISK_URL: base, SITERISK_FAIL_ON: "none" });
  assert.ok(!summary.includes("<img"), "no raw HTML");
  for (const line of summary.split("\n").filter((l) => l.startsWith("| 🔵") || l.startsWith("| 🔴") || l.startsWith("| 🟠") || l.startsWith("| ⚪"))) {
    assert.equal(line.replace(/\\\|/g, "").split("|").length, 5, "table rows keep three cells");
  }
});

test("rejects missing or invalid inputs", async () => {
  assert.equal((await run({})).status, 2);
  assert.equal((await run({ SITERISK_URL: base, SITERISK_FAIL_ON: "banana" })).status, 2);
  assert.equal((await run({ SITERISK_URL: "http://127.0.0.1:1/" })).status, 2);
});
