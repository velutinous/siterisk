/**
 * siterisk checks. Every check is a pure function of a snapshot, so each one
 * can be tested without touching the network.
 *
 * snapshot = {
 *   url, finalUrl, status,
 *   headers: { "lower-case-name": "value" },
 *   cookies: ["raw Set-Cookie header", ...],
 *   html: "page source",
 *   httpUpgrade: true | false | null,   // does http:// redirect to https://?
 *   tls: { daysLeft, protocol } | null,
 *   securityTxt: true | false | null,
 *   exposed: [{ path, what }],          // only filled by --deep
 *   email: { domain, mx, spf: { records, all } | null, dmarc: { policy } | null } | null,   // undefined fields = lookup failed
 * }
 */

const finding = (id, severity, title, detail, fix) => ({ id, severity, title, detail, fix });

const isHttps = (s) => String(s.finalUrl || s.url).startsWith("https://");

function parseCsp(value) {
  const directives = {};
  for (const part of String(value || "").split(";")) {
    const [name, ...rest] = part.trim().split(/\s+/);
    if (name) directives[name.toLowerCase()] = rest;
  }
  return directives;
}

export function checkTransport(s) {
  const out = [];
  if (!isHttps(s)) {
    out.push(finding("no-https", "high", "The site is served over plain HTTP", "Anyone on the network path can read or change what visitors see.", "Serve the site over HTTPS and redirect all HTTP traffic to it."));
    return out;
  }
  if (s.httpUpgrade === false) {
    out.push(finding("no-https-redirect", "high", "HTTP does not redirect to HTTPS", "Visitors who type the address without https:// stay on an unencrypted connection.", "Redirect every http:// request to https:// with a 301."));
  }
  const hsts = s.headers["strict-transport-security"];
  if (!hsts) {
    out.push(finding("no-hsts", "medium", "No Strict-Transport-Security header", "Browsers are not told to always use HTTPS, so a first visit can be downgraded.", "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"));
  } else {
    const age = Number((/max-age=(\d+)/i.exec(hsts) || [])[1] || 0);
    if (age < 15552000) out.push(finding("weak-hsts", "low", "Strict-Transport-Security max-age is short", `max-age is ${age} seconds. Six months (15552000) is the usual minimum.`, "Raise max-age to 31536000."));
  }
  if (s.tls && typeof s.tls.daysLeft === "number") {
    if (s.tls.daysLeft < 0) out.push(finding("cert-expired", "high", "The TLS certificate has expired", `It expired ${-s.tls.daysLeft} days ago.`, "Renew the certificate."));
    else if (s.tls.daysLeft < 14) out.push(finding("cert-expiring", "medium", "The TLS certificate expires soon", `It expires in ${s.tls.daysLeft} days.`, "Renew the certificate, and check that auto-renewal works."));
  }
  if (s.tls && /^TLSv1(\.1)?$/.test(s.tls.protocol || "")) {
    out.push(finding("old-tls", "medium", "The server negotiated an outdated TLS version", `Connection used ${s.tls.protocol}.`, "Disable TLS 1.0 and 1.1. Allow only TLS 1.2 and 1.3."));
  }
  return out;
}

export function checkHeaders(s) {
  const out = [];
  const h = s.headers;
  const csp = h["content-security-policy"];
  const directives = parseCsp(csp);

  if (!csp) {
    out.push(finding("no-csp", "medium", "No Content-Security-Policy header", "Nothing limits which scripts can run, so an injected script has free rein.", "Add a Content-Security-Policy. Start with: default-src 'self'"));
  } else {
    const scripts = directives["script-src"] || directives["default-src"] || [];
    if (scripts.includes("'unsafe-inline'") && !scripts.some((v) => /^'(nonce|sha\d+)-/.test(v))) {
      out.push(finding("csp-unsafe-inline", "low", "Content-Security-Policy allows inline scripts", "'unsafe-inline' removes most of the protection a policy gives against script injection.", "Move inline scripts to files, or allow them with nonces or hashes."));
    }
    if (scripts.includes("'unsafe-eval'")) {
      out.push(finding("csp-unsafe-eval", "low", "Content-Security-Policy allows eval", "'unsafe-eval' lets strings be run as code.", "Remove 'unsafe-eval' from script-src."));
    }
    if (scripts.includes("*") || scripts.includes("http:") || scripts.includes("https:")) {
      out.push(finding("csp-wildcard", "low", "Content-Security-Policy allows scripts from anywhere", "A wildcard script source does not restrict where scripts load from.", "List the exact script origins the site uses."));
    }
  }

  if (!h["x-frame-options"] && !directives["frame-ancestors"]) {
    out.push(finding("clickjacking", "medium", "The page can be framed by other sites", "Another site can load this one invisibly and trick visitors into clicking on it.", "Add: Content-Security-Policy: frame-ancestors 'none' (or 'self')"));
  }
  if (String(h["x-content-type-options"] || "").toLowerCase() !== "nosniff") {
    out.push(finding("no-nosniff", "low", "No X-Content-Type-Options: nosniff", "Browsers may guess file types, which can turn an upload into a running script.", "Add: X-Content-Type-Options: nosniff"));
  }
  if (!h["referrer-policy"]) {
    out.push(finding("no-referrer-policy", "low", "No Referrer-Policy header", "Full page addresses, including any private parts, can be sent to other sites.", "Add: Referrer-Policy: strict-origin-when-cross-origin"));
  }
  if (!h["permissions-policy"]) {
    out.push(finding("no-permissions-policy", "info", "No Permissions-Policy header", "Embedded content is free to ask for the camera, microphone or location.", "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()"));
  }

  if (/\d/.test(h["server"] || "")) {
    out.push(finding("server-version", "low", "The Server header reveals a version number", `Server: ${h["server"]}`, "Hide the version so attackers can't match it to known bugs."));
  }
  if (h["x-powered-by"]) {
    out.push(finding("powered-by", "low", "X-Powered-By reveals the technology in use", `X-Powered-By: ${h["x-powered-by"]}`, "Remove the X-Powered-By header."));
  }

  if (h["access-control-allow-origin"] === "*" && String(h["access-control-allow-credentials"]).toLowerCase() === "true") {
    out.push(finding("cors-wildcard-credentials", "high", "CORS allows any site to make credentialed requests", "Access-Control-Allow-Origin: * together with Allow-Credentials: true is a dangerous combination.", "Return a specific allowed origin instead of *."));
  }
  return out;
}

export function parseCookie(raw) {
  const [pair, ...attrs] = String(raw).split(";");
  const name = pair.split("=")[0].trim();
  const flags = attrs.map((a) => a.trim().toLowerCase());
  const sameSite = (flags.find((f) => f.startsWith("samesite=")) || "").split("=")[1] || null;
  return { name, secure: flags.includes("secure"), httpOnly: flags.includes("httponly"), sameSite };
}

const SESSION_NAME = /sess|sid|auth|token|login|jwt|csrf|xsrf|user|account|remember/i;

export function checkCookies(s) {
  const out = [];
  for (const raw of s.cookies || []) {
    const c = parseCookie(raw);
    if (!c.name) continue;
    const sensitive = SESSION_NAME.test(c.name);
    if (!c.secure && isHttps(s)) {
      out.push(finding("cookie-not-secure", sensitive ? "medium" : "low", `Cookie "${c.name}" is missing the Secure flag`, "It can be sent over an unencrypted connection.", "Add the Secure attribute."));
    }
    if (!c.httpOnly && sensitive) {
      out.push(finding("cookie-not-httponly", "medium", `Cookie "${c.name}" is missing the HttpOnly flag`, "Page scripts can read it, so a script injection can steal the session.", "Add the HttpOnly attribute."));
    }
    if (!c.sameSite) {
      out.push(finding("cookie-no-samesite", "low", `Cookie "${c.name}" has no SameSite attribute`, "It relies on browser defaults to stay out of cross-site requests.", "Add SameSite=Lax, or Strict for session cookies."));
    } else if (c.sameSite === "none" && !c.secure) {
      out.push(finding("cookie-samesite-none", "medium", `Cookie "${c.name}" uses SameSite=None without Secure`, "Browsers reject this combination, and it signals a cross-site cookie sent in the clear.", "Add Secure, or use SameSite=Lax."));
    }
  }
  return out;
}

function tags(html, name) {
  const found = [];
  const re = new RegExp(`<${name}\\b([^>]*)>`, "gi");
  let m;
  while ((m = re.exec(html))) {
    const attrs = {};
    const attrRe = /([a-zA-Z_:][\w:.-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
    let a;
    while ((a = attrRe.exec(m[1]))) attrs[a[1].toLowerCase()] = a[2] ?? a[3] ?? a[4] ?? "";
    found.push(attrs);
  }
  return found;
}

export function checkContent(s) {
  const out = [];
  const html = String(s.html || "").replace(/<!--[\s\S]*?-->/g, "");
  if (!html) return out;
  const https = isHttps(s);
  let host = "";
  try {
    host = new URL(s.finalUrl || s.url).host;
  } catch {}

  const scripts = tags(html, "script");
  if (https) {
    const active = [
      ...scripts.map((t) => t.src),
      ...tags(html, "iframe").map((t) => t.src),
      ...tags(html, "link").filter((t) => /stylesheet/i.test(t.rel || "")).map((t) => t.href),
    ].filter((u) => /^http:\/\//i.test(u || ""));
    const passive = [...tags(html, "img"), ...tags(html, "video"), ...tags(html, "audio"), ...tags(html, "source")].map((t) => t.src).filter((u) => /^http:\/\//i.test(u || ""));
    if (active.length) {
      out.push(finding("mixed-active", "high", "Scripts, styles or frames are loaded over HTTP", `${active.length} found, for example ${active[0]}`, "Load every script, stylesheet and frame over https://."));
    }
    if (passive.length) {
      out.push(finding("mixed-passive", "medium", "Images or media are loaded over HTTP", `${passive.length} found, for example ${passive[0]}`, "Load all images and media over https://."));
    }
  }

  const forms = tags(html, "form");
  const insecureForm = forms.find((f) => /^http:\/\//i.test(f.action || ""));
  if (insecureForm) {
    out.push(finding("form-http", "high", "A form submits over plain HTTP", `Form action: ${insecureForm.action}`, "Point the form at an https:// address."));
  }
  if (!https && tags(html, "input").some((i) => (i.type || "").toLowerCase() === "password")) {
    out.push(finding("password-http", "high", "A password field is served over plain HTTP", "Passwords typed here travel unencrypted.", "Serve every page with a login form over HTTPS."));
  }

  const external = scripts.filter((t) => {
    if (!t.src || !/^(https?:)?\/\//i.test(t.src)) return false;
    try {
      return new URL(t.src, "https://x").host !== host;
    } catch {
      return false;
    }
  });
  const noSri = external.filter((t) => !t.integrity);
  if (noSri.length) {
    out.push(finding("no-sri", "low", "Third-party scripts load without integrity checks", `${noSri.length} of ${external.length} external scripts have no integrity attribute, for example ${noSri[0].src}`, "Add integrity and crossorigin attributes, or host the scripts yourself."));
  }
  return out;
}

export function checkExtras(s) {
  const out = [];
  if (s.securityTxt === false) {
    out.push(finding("no-security-txt", "info", "No security.txt file", "Researchers who find a problem have no listed way to report it.", "Publish /.well-known/security.txt with a contact address."));
  }
  for (const e of s.exposed || []) {
    out.push(finding("exposed-file", "high", `${e.path} is publicly readable`, e.what, "Remove the file from the published site or block access to it, then rotate any secrets it held."));
  }
  return out;
}

export function checkEmail(s) {
  const out = [];
  const e = s.email;
  if (!e) return out;
  const { domain, spf, dmarc } = e;
  const enforced = dmarc && (dmarc.policy === "reject" || dmarc.policy === "quarantine");

  if (spf && spf.all === "+") {
    out.push(finding("spf-allows-anyone", "high", `The email rules for ${domain} let anyone send as it`, "The SPF record ends in +all, which approves every mail server in the world.", "Change +all to -all (or ~all) in the SPF record."));
  }
  if (spf && spf.records > 1) {
    out.push(finding("spf-multiple", "medium", `${domain} has more than one SPF record`, "Mail servers treat several SPF records as an error and ignore all of them.", "Merge them into a single TXT record that starts with v=spf1."));
  }

  if (e.mx === false) {
    // A domain that sends no email is the easiest one to forge, unless it says so.
    const locked = enforced || (spf && spf.all === "-");
    if (spf !== undefined && dmarc !== undefined && !locked) {
      out.push(finding("email-unprotected", "low", `Nothing stops forged email from ${domain}`, "The domain does not receive email, and has no rule telling the world to reject mail claiming to come from it.", `Publish two TXT records: "v=spf1 -all" on ${domain}, and "v=DMARC1; p=reject" on _dmarc.${domain}.`));
    }
    return out;
  }
  if (e.mx !== true) return out;

  if (spf === null) {
    out.push(finding("no-spf", "medium", `${domain} does not say which servers may send its email`, "With no SPF record, receiving mail servers cannot tell real mail from forged mail.", "Publish an SPF TXT record listing your mail provider, ending in -all or ~all."));
  } else if (spf && !spf.redirect && (spf.all === "?" || spf.all === null)) {
    out.push(finding("spf-neutral", "low", `The SPF record for ${domain} does not reject other senders`, "It lists allowed servers but gives no verdict on everyone else.", "End the SPF record with -all or ~all."));
  }
  if (dmarc === null) {
    out.push(finding("no-dmarc", "medium", `Anyone can send email that appears to come from ${domain}`, "There is no DMARC record, so forged messages using this domain are delivered as normal. This is how invoice and password phishing reaches customers.", `Publish a TXT record on _dmarc.${domain}. Start with "v=DMARC1; p=none; rua=mailto:you@${domain}" to collect reports, then move to p=quarantine.`));
  } else if (dmarc && !enforced) {
    out.push(finding("dmarc-monitor-only", "low", `Forged email from ${domain} is reported but still delivered`, `The DMARC policy is p=${dmarc.policy || "none"}, which only monitors.`, "Once the reports show your real mail passing, change the policy to p=quarantine, then p=reject."));
  }
  return out;
}

/**
 * The email records in one plain sentence, for reports.
 * @returns {{state: "protected"|"partly"|"exposed"|"unknown", text: string}}
 */
export function describeEmail(email) {
  if (!email || email.spf === undefined || email.dmarc === undefined || email.mx === null || email.mx === undefined) {
    return { state: "unknown", text: "Email protection could not be checked from this network." };
  }
  const { domain, spf, dmarc } = email;
  const enforced = dmarc && (dmarc.policy === "reject" || dmarc.policy === "quarantine");
  const wideOpen = spf && spf.all === "+";
  if (email.mx === false) {
    return enforced || (spf && spf.all === "-")
      ? { state: "protected", text: `${domain} does not receive email, and tells the world to reject mail claiming to come from it.` }
      : { state: "partly", text: `${domain} does not receive email, but nothing tells the world to reject mail claiming to come from it.` };
  }
  if (enforced && spf && !wideOpen) {
    return { state: "protected", text: `Forged email from ${domain} is ${dmarc.policy === "reject" ? "rejected" : "sent to spam"}. It publishes who may send its mail (SPF) and what to do with fakes (DMARC, ${dmarc.policy}).` };
  }
  if (!dmarc && !spf) return { state: "exposed", text: `Anyone can send email that appears to come from ${domain}. It publishes neither SPF nor DMARC.` };
  if (wideOpen) return { state: "exposed", text: `The SPF record for ${domain} approves every mail server in the world.` };
  if (!dmarc) return { state: "partly", text: `${domain} lists who may send its mail (SPF), but has no DMARC record, so forged mail is still delivered.` };
  if (!enforced) return { state: "partly", text: `${domain} only monitors forged email (DMARC ${dmarc.policy || "none"}). Fakes are reported but still delivered.` };
  return { state: "partly", text: `${domain} has a DMARC policy but no SPF record listing who may send its mail.` };
}

const ORDER = { high: 0, medium: 1, low: 2, info: 3 };
const COST = { high: 25, medium: 10, low: 3, info: 0 };

export function runChecks(snapshot) {
  const s = { headers: {}, cookies: [], exposed: [], ...snapshot };
  const findings = [...checkTransport(s), ...checkHeaders(s), ...checkCookies(s), ...checkContent(s), ...checkEmail(s), ...checkExtras(s)];
  return findings.sort((a, b) => ORDER[a.severity] - ORDER[b.severity]);
}

export function score(findings) {
  const points = Math.max(0, 100 - findings.reduce((sum, f) => sum + COST[f.severity], 0));
  const grade = points >= 90 ? "A" : points >= 75 ? "B" : points >= 60 ? "C" : points >= 40 ? "D" : "F";
  return { points, grade };
}
