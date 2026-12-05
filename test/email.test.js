import { test } from "node:test";
import assert from "node:assert/strict";
import { mailDomain, dmarcCandidates, parseSpf, parseDmarc, lookupEmail, CONTROL } from "../lib/email.js";
import { checkEmail, runChecks, describeEmail } from "../lib/checks.js";

const ids = (email) => checkEmail({ email }).map((f) => f.id);
const notFound = () => Promise.reject(Object.assign(new Error("nope"), { code: "ENOTFOUND" }));
/** A fake DNS: `zone` maps a name to its TXT records, `mx` lists domains with a mail server. */
const dns = (zone, mx = []) => ({
  resolveTxt: (name) => (name === CONTROL ? Promise.resolve([["v=spf1 -all"]]) : name in zone ? Promise.resolve(zone[name].map((r) => [r])) : notFound()),
  resolveMx: (name) => (mx.includes(name) ? Promise.resolve([{ exchange: "mail.host.test", priority: 10 }]) : notFound()),
});

test("the mail domain drops www, and DMARC is looked for on parent domains too", () => {
  assert.equal(mailDomain("WWW.Shop.co.uk."), "shop.co.uk");
  assert.deepEqual(dmarcCandidates("app.shop.co.uk"), ["app.shop.co.uk", "shop.co.uk", "co.uk"]);
  assert.deepEqual(dmarcCandidates("shop.com"), ["shop.com"]);
});

test("SPF records are parsed, including split chunks and look-alikes", () => {
  assert.equal(parseSpf([["google-site-verification=abc"]]), null);
  assert.equal(parseSpf([["v=spf10 -all"]]), null, "v=spf10 is not SPF");
  assert.deepEqual(parseSpf([["v=spf1 include:_spf.mail.test ", "-all"]]), { records: 1, all: "-", redirect: false });
  assert.equal(parseSpf([["v=spf1 a mx all"]]).all, "+", "a bare all means +all");
  assert.equal(parseSpf([["v=spf1 include:x.test"]]).all, null);
  assert.equal(parseSpf([["v=spf1 redirect=_spf.x.test"]]).redirect, true);
  assert.equal(parseSpf([["v=spf1 -all"], ["v=spf1 ~all"]]).records, 2);
});

test("DMARC records are parsed", () => {
  assert.equal(parseDmarc([["v=spf1 -all"]]), null);
  assert.deepEqual(parseDmarc([["v=DMARC1; p=reject; rua=mailto:x@y.test"]]), { policy: "reject" });
  assert.deepEqual(parseDmarc([["v=DMARC1;p=None"]]), { policy: "none" });
  assert.deepEqual(parseDmarc([["v=DMARC1; sp=reject"]]), { policy: null }, "sp= is not p=");
});

test("a well protected mail domain has no findings", () => {
  assert.deepEqual(ids({ domain: "shop.test", mx: true, spf: { records: 1, all: "-" }, dmarc: { policy: "reject" } }), []);
  assert.deepEqual(ids({ domain: "shop.test", mx: true, spf: { records: 1, all: "~" }, dmarc: { policy: "quarantine" } }), []);
});

test("a mail domain with no SPF or DMARC can be impersonated", () => {
  const found = checkEmail({ email: { domain: "shop.test", mx: true, spf: null, dmarc: null } });
  assert.deepEqual(found.map((f) => f.id), ["no-spf", "no-dmarc"]);
  assert.ok(found.every((f) => f.severity === "medium"));
  assert.ok(found[1].title.includes("shop.test"));
});

test("weaker settings get milder findings, and +all is the serious one", () => {
  assert.deepEqual(ids({ domain: "d.test", mx: true, spf: { records: 1, all: "~" }, dmarc: { policy: "none" } }), ["dmarc-monitor-only"]);
  assert.deepEqual(ids({ domain: "d.test", mx: true, spf: { records: 1, all: "?" }, dmarc: { policy: "reject" } }), ["spf-neutral"]);
  assert.deepEqual(ids({ domain: "d.test", mx: true, spf: { records: 1, all: null, redirect: true }, dmarc: { policy: "reject" } }), []);
  assert.deepEqual(ids({ domain: "d.test", mx: true, spf: { records: 2, all: "-" }, dmarc: { policy: "reject" } }), ["spf-multiple"]);
  const open = checkEmail({ email: { domain: "d.test", mx: true, spf: { records: 1, all: "+" }, dmarc: { policy: "reject" } } });
  assert.equal(open[0].id, "spf-allows-anyone");
  assert.equal(open[0].severity, "high");
});

test("a domain that receives no mail gets one mild finding, or none if it is locked", () => {
  assert.deepEqual(ids({ domain: "d.test", mx: false, spf: null, dmarc: null }), ["email-unprotected"]);
  assert.deepEqual(ids({ domain: "d.test", mx: false, spf: { records: 1, all: "-" }, dmarc: null }), []);
  assert.deepEqual(ids({ domain: "d.test", mx: false, spf: null, dmarc: { policy: "reject" } }), []);
});

test("when a lookup failed, nothing is claimed", () => {
  assert.deepEqual(ids(null), []);
  assert.deepEqual(ids({ domain: "d.test", mx: null, spf: undefined, dmarc: undefined }), []);
  assert.deepEqual(ids({ domain: "d.test", mx: true, spf: undefined, dmarc: undefined }), []);
  assert.deepEqual(ids({ domain: "d.test", mx: false, spf: null, dmarc: undefined }), []);
  assert.deepEqual(runChecks({ url: "https://d.test/", headers: {} }).filter((f) => /spf|dmarc|email/.test(f.id)), []);
});

test("lookupEmail reads the records through the resolver", async () => {
  const resolver = dns({ "shop.co.uk": ["v=spf1 include:mail.test ~all", "other=1"], "_dmarc.shop.co.uk": ["v=DMARC1; p=quarantine"] }, ["shop.co.uk"]);
  assert.deepEqual(await lookupEmail("www.shop.co.uk", resolver), { domain: "shop.co.uk", mx: true, spf: { records: 1, all: "~", redirect: false }, dmarc: { policy: "quarantine" } });
});

test("lookupEmail finds a DMARC policy on the parent domain", async () => {
  const resolver = dns({ "_dmarc.shop.com": ["v=DMARC1; p=reject"] });
  const found = await lookupEmail("app.shop.com", resolver);
  assert.deepEqual(found, { domain: "app.shop.com", mx: false, spf: null, dmarc: { policy: "reject" } });
});

test("a null MX record means the domain takes no mail", async () => {
  const resolver = { ...dns({}), resolveMx: () => Promise.resolve([{ exchange: "", priority: 0 }]) };
  assert.equal((await lookupEmail("parked.com", resolver)).mx, false);
});

test("a DNS failure is reported as unknown, not as missing", async () => {
  const broken = () => Promise.reject(Object.assign(new Error("timeout"), { code: "ETIMEOUT" }));
  const found = await lookupEmail("shop.com", { resolveTxt: (name) => (name === CONTROL ? Promise.resolve([["x"]]) : broken()), resolveMx: broken });
  assert.deepEqual(found, { domain: "shop.com", mx: null, spf: undefined, dmarc: undefined });
  assert.deepEqual(ids(found), []);
});

test("a resolver that hides TXT records is not trusted about missing records", async () => {
  const blind = { resolveTxt: notFound, resolveMx: notFound };
  const found = await lookupEmail("shop.com", blind);
  assert.deepEqual(found, { domain: "shop.com", mx: null, spf: undefined, dmarc: undefined });
  assert.deepEqual(ids(found), []);
});

test("IP addresses and local names are skipped", async () => {
  const never = { resolveTxt: () => assert.fail("no lookup expected"), resolveMx: () => assert.fail("no lookup expected") };
  for (const host of ["127.0.0.1", "localhost", "intranet.local", "[::1]", "site.test"]) assert.equal(await lookupEmail(host, never), null);
});

test("the one-sentence verdict agrees with the findings", () => {
  const cases = [
    [{ domain: "d.test", mx: true, spf: { records: 1, all: "-" }, dmarc: { policy: "reject" } }, "protected", /rejected/],
    [{ domain: "d.test", mx: true, spf: { records: 1, all: "~" }, dmarc: { policy: "quarantine" } }, "protected", /sent to spam/],
    [{ domain: "d.test", mx: true, spf: null, dmarc: null }, "exposed", /Anyone can send/],
    [{ domain: "d.test", mx: true, spf: { records: 1, all: "+" }, dmarc: { policy: "reject" } }, "exposed", /every mail server/],
    [{ domain: "d.test", mx: true, spf: { records: 1, all: "~" }, dmarc: null }, "partly", /no DMARC/],
    [{ domain: "d.test", mx: true, spf: { records: 1, all: "~" }, dmarc: { policy: "none" } }, "partly", /only monitors/],
    [{ domain: "d.test", mx: true, spf: null, dmarc: { policy: "reject" } }, "partly", /no SPF/],
    [{ domain: "d.test", mx: false, spf: { records: 1, all: "-" }, dmarc: null }, "protected", /does not receive email/],
    [{ domain: "d.test", mx: false, spf: null, dmarc: null }, "partly", /nothing tells/],
    [{ domain: "d.test", mx: null, spf: undefined, dmarc: undefined }, "unknown", /could not be checked/],
    [null, "unknown", /could not be checked/],
  ];
  for (const [email, state, words] of cases) {
    const verdict = describeEmail(email);
    assert.equal(verdict.state, state, JSON.stringify(email));
    assert.match(verdict.text, words);
    const serious = checkEmail({ email }).some((f) => f.severity === "high" || f.severity === "medium");
    if (state === "protected" || state === "unknown") assert.ok(!serious, `no serious finding when ${state}`);
    if (state === "exposed") assert.ok(serious, "exposed always comes with a serious finding");
  }
});
