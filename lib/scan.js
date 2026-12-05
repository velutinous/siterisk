import tls from "node:tls";
import { runChecks, score } from "./checks.js";
import { lookupEmail } from "./email.js";

const UA = "siterisk/1.0 (+https://github.com/velutinous/siterisk)";
const TIMEOUT = 10000;

async function get(url, options = {}) {
  return fetch(url, { headers: { "User-Agent": UA, Accept: "text/html,*/*" }, signal: AbortSignal.timeout(TIMEOUT), ...options });
}

function tlsInfo(host, port) {
  return new Promise((resolve) => {
    const socket = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout: TIMEOUT }, () => {
      const cert = socket.getPeerCertificate();
      const daysLeft = cert?.valid_to ? Math.floor((new Date(cert.valid_to) - Date.now()) / 86400000) : null;
      resolve({ daysLeft, protocol: socket.getProtocol() });
      socket.end();
    });
    socket.on("error", () => resolve(null));
    socket.on("timeout", () => {
      socket.destroy();
      resolve(null);
    });
  });
}

/** Files that should never be public. Each has a signature so a custom 404 page is not a false alarm. */
export const DEEP_PROBES = [
  { path: "/.git/HEAD", test: (b) => /^ref: refs\//.test(b), what: "The Git repository is exposed, so the full source code and its history can be downloaded." },
  { path: "/.env", test: (b) => /^[A-Z][A-Z0-9_]*=.+/m.test(b) && !/<html/i.test(b), what: "An environment file is exposed. These usually hold passwords and API keys." },
  { path: "/.DS_Store", test: (b) => b.includes("Bud1"), what: "A macOS folder index is exposed, which lists file names on the server." },
  { path: "/phpinfo.php", test: (b) => /phpinfo\(\)|PHP Version/i.test(b), what: "A PHP info page is exposed, which reveals server configuration." },
  { path: "/wp-config.php.bak", test: (b) => /DB_PASSWORD/.test(b), what: "A WordPress config backup is exposed, including database credentials." },
];

export function normalizeUrl(input) {
  const raw = String(input || "").trim();
  if (!raw) throw new Error("Give a website address, such as example.com");
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) && !/^https?:\/\//i.test(raw)) throw new Error("Only http and https addresses can be scanned");
  const url = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`);
  return url;
}

export async function collect(input, { deep = false, email = true, resolver } = {}) {
  const url = normalizeUrl(input);
  const response = await get(url);
  const finalUrl = new URL(response.url);
  const html = (response.headers.get("content-type") || "").includes("html") ? (await response.text()).slice(0, 2_000_000) : "";

  const headers = {};
  response.headers.forEach((value, name) => (headers[name.toLowerCase()] = value));
  const cookies = response.headers.getSetCookie?.() ?? [];

  const snapshot = { url: url.href, finalUrl: finalUrl.href, status: response.status, headers, cookies, html, httpUpgrade: null, tls: null, securityTxt: null, exposed: [], email: null };

  if (finalUrl.protocol === "https:") {
    const [upgrade, cert, sec] = await Promise.all([
      get(`http://${finalUrl.host}/`, { redirect: "manual" }).then((r) => r.status >= 300 && r.status < 400 && String(r.headers.get("location") || "").startsWith("https://")).catch(() => null),
      tlsInfo(finalUrl.hostname, Number(finalUrl.port) || 443),
      get(new URL("/.well-known/security.txt", finalUrl)).then((r) => r.ok && r.text().then((t) => /^contact:/im.test(t))).catch(() => null),
    ]);
    snapshot.httpUpgrade = upgrade;
    snapshot.tls = cert;
    snapshot.securityTxt = sec;
  }

  if (email) snapshot.email = await lookupEmail(finalUrl.hostname, resolver).catch(() => null);

  if (deep) {
    for (const probe of DEEP_PROBES) {
      try {
        const r = await get(new URL(probe.path, finalUrl), { redirect: "manual" });
        if (r.status === 200 && probe.test((await r.text()).slice(0, 5000))) snapshot.exposed.push({ path: probe.path, what: probe.what });
      } catch {}
    }
  }
  return snapshot;
}

export async function scan(input, options) {
  const snapshot = await collect(input, options);
  const findings = runChecks(snapshot);
  // The email records are included as found, so a clean result can be told apart from a lookup that could not be made.
  return { url: snapshot.finalUrl, status: snapshot.status, ...score(findings), findings, email: snapshot.email ?? null };
}
export { fixFor, HOSTS } from "./fixes.js";
export { describeEmail } from "./checks.js";
