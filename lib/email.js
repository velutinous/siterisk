/**
 * Can someone send email that pretends to come from this site's domain?
 * Two public DNS records decide that: SPF (who may send) and DMARC (what to do
 * with mail that fails). Looking them up is passive: they are published for
 * every mail server in the world to read.
 */
import { Resolver } from "node:dns/promises";

/** The domain email would come from: the host without a leading "www.". */
export function mailDomain(hostname) {
  return String(hostname || "").toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
}

/** Where a DMARC policy may live: the domain itself, then each parent down to two labels. */
export function dmarcCandidates(domain) {
  const labels = domain.split(".");
  const out = [];
  for (let i = 0; labels.length - i >= 2; i++) out.push(labels.slice(i).join("."));
  return out;
}

/** TXT lookups return each record as a list of chunks. Join the chunks. */
const flatten = (records) => (records || []).map((chunks) => (Array.isArray(chunks) ? chunks.join("") : String(chunks)));

/** @returns {{records: number, all: string|null}|null} `all` is "-", "~", "?", "+" or null when there is no "all" rule */
export function parseSpf(txtRecords) {
  const spf = flatten(txtRecords).filter((r) => /^v=spf1(\s|$)/i.test(r.trim()));
  if (!spf.length) return null;
  const terms = spf[0].trim().split(/\s+/).slice(1);
  const all = terms.find((t) => /^[-~?+]?all$/i.test(t));
  const redirect = terms.some((t) => /^redirect=/i.test(t));
  return { records: spf.length, all: all ? (/^[-~?+]/.test(all) ? all[0] : "+") : null, redirect };
}

/** @returns {{policy: string|null}|null} */
export function parseDmarc(txtRecords) {
  const record = flatten(txtRecords).find((r) => /^v=DMARC1\s*(;|$)/i.test(r.trim()));
  if (!record) return null;
  const policy = (/(?:^|;)\s*p\s*=\s*([a-z]+)/i.exec(record) || [])[1];
  return { policy: policy ? policy.toLowerCase() : null };
}

/** A domain that has published TXT records for many years. Only used to test that the resolver can see TXT records at all. */
export const CONTROL = "google.com";

const MISSING = new Set(["ENOTFOUND", "ENODATA", "NXDOMAIN"]);
/** Run a lookup. "No such record" is an answer (empty list). Anything else means we could not find out (null). */
async function ask(lookup) {
  try {
    return await lookup();
  } catch (error) {
    return MISSING.has(error?.code) ? [] : null;
  }
}

/**
 * Look up the email records for a host.
 * @param {string} hostname
 * @param {{resolveMx: Function, resolveTxt: Function}} [resolver] injectable for tests
 * @returns {Promise<{domain: string, mx: boolean|null, spf: object|null|undefined, dmarc: object|null|undefined}|null>}
 *   A field is `undefined` when the lookup failed, so nothing is claimed about it. Null overall for IP addresses and local names.
 */
export async function lookupEmail(hostname, resolver) {
  const domain = mailDomain(hostname);
  if (!domain.includes(".") || /^[\d.]+$/.test(domain) || domain.includes(":") || /\.(test|localhost|local|internal|example|invalid)$/.test(domain)) return null;
  const dns = resolver ?? new Resolver({ timeout: 4000, tries: 2 });
  // Control question first. Some networks answer address lookups but hide TXT records, which would make
  // every domain look unprotected. A domain known to publish TXT records tells us whether to trust "none found".
  const control = await ask(() => dns.resolveTxt(CONTROL));
  if (!control?.length) return { domain, mx: null, spf: undefined, dmarc: undefined };
  const [mx, txt] = await Promise.all([ask(() => dns.resolveMx(domain)), ask(() => dns.resolveTxt(domain))]);
  let dmarc;
  for (const candidate of dmarcCandidates(domain)) {
    const records = await ask(() => dns.resolveTxt(`_dmarc.${candidate}`));
    if (records === null) { dmarc = undefined; break; }
    dmarc = parseDmarc(records);
    if (dmarc) break;
  }
  return {
    domain,
    // A "null MX" (a single record pointing at ".") is the standard way to say "this domain receives no mail".
    mx: mx === null ? null : mx.some((r) => r.exchange && r.exchange !== "."),
    spf: txt === null ? undefined : parseSpf(txt),
    dmarc,
  };
}
