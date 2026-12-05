/**
 * Turn findings into the settings that fix them, in the format of the place the site is hosted.
 * Only response headers can be fixed this way. Everything else needs a person.
 */

/** finding id -> the header that fixes it */
const HEADER_FIXES = {
  "no-hsts": ["Strict-Transport-Security", "max-age=31536000; includeSubDomains"],
  "weak-hsts": ["Strict-Transport-Security", "max-age=31536000; includeSubDomains"],
  clickjacking: ["X-Frame-Options", "SAMEORIGIN"],
  "no-nosniff": ["X-Content-Type-Options", "nosniff"],
  "no-referrer-policy": ["Referrer-Policy", "strict-origin-when-cross-origin"],
  "no-permissions-policy": ["Permissions-Policy", "camera=(), microphone=(), geolocation=()"],
};

// A strict Content-Security-Policy can break a working site, so it is offered in report-only mode:
// the browser reports what it would have blocked, and blocks nothing.
const CSP_TRIAL = ["Content-Security-Policy-Report-Only", "default-src 'self'"];

export const HOSTS = {
  pages: "Cloudflare Pages or Netlify (a _headers file)",
  vercel: "Vercel (vercel.json)",
  nginx: "nginx",
  apache: "Apache (.htaccess)",
};

/**
 * @param {{id: string}[]} findings
 * @returns {{headers: [string, string][], trial: [string, string][], manual: object[]}}
 *   headers are safe to add as they are; trial headers only report; manual findings need a person.
 */
export function plan(findings) {
  const headers = new Map();
  const trial = [];
  const manual = [];
  for (const f of findings) {
    if (HEADER_FIXES[f.id]) headers.set(...HEADER_FIXES[f.id]);
    else if (f.id === "no-csp") trial.push(CSP_TRIAL);
    else if (f.severity !== "info") manual.push(f);
  }
  return { headers: [...headers], trial, manual };
}

const WRITERS = {
  pages: (all) => ["/*", ...all.map(([name, value]) => `  ${name}: ${value}`)].join("\n"),
  vercel: (all) => JSON.stringify({ headers: [{ source: "/(.*)", headers: all.map(([key, value]) => ({ key, value })) }] }, null, 2),
  nginx: (all) => all.map(([name, value]) => `add_header ${name} "${value}" always;`).join("\n"),
  apache: (all) => ["<IfModule mod_headers.c>", ...all.map(([name, value]) => `  Header always set ${name} "${value}"`), "</IfModule>"].join("\n"),
};

/**
 * The settings to add, as text ready to paste.
 * @param {{id: string}[]} findings
 * @param {keyof HOSTS} host
 * @returns {{config: string, fixed: number, trial: boolean, manual: object[]}} config is "" when no header needs adding
 */
export function fixFor(findings, host) {
  if (!Object.hasOwn(WRITERS, host)) throw new RangeError(`Unknown host "${host}". Use one of: ${Object.keys(HOSTS).join(", ")}.`);
  const { headers, trial, manual } = plan(findings);
  const all = [...headers, ...trial];
  const fixed = findings.filter((f) => HEADER_FIXES[f.id]).length;
  return { config: all.length ? WRITERS[host](all) : "", fixed, trial: trial.length > 0, manual };
}

/** The fix for every supported host at once, for reports that let the reader choose. Null when there is nothing to add. */
export function allFixes(findings) {
  const out = {};
  for (const host of Object.keys(HOSTS)) {
    const { config, fixed, trial } = fixFor(findings, host);
    if (!config) return null;
    out[host] = { config, fixed, trial };
  }
  return out;
}
