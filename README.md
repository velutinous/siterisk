<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=0:7F5AF0,100:2CB67D&height=180&section=header&text=siterisk%20%F0%9F%94%8E&fontSize=48&fontColor=ffffff&fontAlignY=38" alt="siterisk" width="100%" />
</p>

<p align="center">
  <b>Scan any website for common security risks, from your terminal, in a few seconds.</b><br>
  A plain-English report, a grade from A to F, and the exact fix for every finding. Zero dependencies.
</p>

<p align="center">
  <a href="https://github.com/velutinous/siterisk/actions/workflows/test.yml"><img src="https://github.com/velutinous/siterisk/actions/workflows/test.yml/badge.svg" alt="Tests" /></a>
  <img src="https://img.shields.io/badge/dependencies-0-2CB67D" alt="Zero dependencies" />
  <img src="https://img.shields.io/badge/license-MIT-7F5AF0" alt="MIT license" />
  <a href="https://github.com/velutinous/siterisk/stargazers"><img src="https://img.shields.io/github/stars/velutinous/siterisk?color=7F5AF0" alt="Stars" /></a>
</p>

<p align="center">
  <a href="https://velutinous.github.io/siterisk/"><b>See live reports for well-known sites →</b></a>
</p>

---

## Try it

```bash
npx github:velutinous/siterisk example.com
```

```
  https://example.com/
  Grade D  42/100

  HIGH   HTTP does not redirect to HTTPS
         Visitors who type the address without https:// stay on an unencrypted connection.
         Fix: Redirect every http:// request to https:// with a 301.

  MEDIUM No Content-Security-Policy header
         Nothing limits which scripts can run, so an injected script has free rein.
         Fix: Add a Content-Security-Policy. Start with: default-src 'self'

  MEDIUM Cookie "session" is missing the HttpOnly flag
         Page scripts can read it, so a script injection can steal the session.
         Fix: Add the HttpOnly attribute.

  1 high, 2 medium, 0 low, 0 info
```

*(Sample output.)* You need Node.js 20 or newer. Nothing is installed globally and no account is needed.

## What it checks

| Area | Checks |
|---|---|
| **Encryption** | HTTPS in use, HTTP redirects to HTTPS, HSTS present and long enough, certificate expiry, outdated TLS versions |
| **Browser protections** | Content-Security-Policy present and not weakened by `unsafe-inline`, `unsafe-eval` or wildcards, clickjacking protection, `nosniff`, Referrer-Policy, Permissions-Policy |
| **Cookies** | `Secure`, `HttpOnly` and `SameSite` on every cookie, with session cookies weighted higher |
| **Page content** | Scripts, styles, frames and media loaded over HTTP, forms that submit over HTTP, password fields on unencrypted pages, third-party scripts without integrity checks |
| **Information leaks** | Server version numbers, `X-Powered-By`, dangerous CORS settings |
| **Email spoofing** | Whether anyone can send email that appears to come from the site's domain: SPF present and not open to everyone, DMARC present and enforced. Domains that send no mail are checked for a "reject everything" rule. |
| **Housekeeping** | A `security.txt` contact for researchers |
| **Exposed files** (`--deep`) | A public `.git` folder, `.env` file, `.DS_Store`, `phpinfo.php` or WordPress config backup |

Each exposed-file check looks for the file's real signature, so a site that answers every address with the same page does not raise a false alarm.

The email check reads public DNS records. Some networks hide those records, which would make every domain look unprotected, so `siterisk` first asks a control question it knows the answer to. If the network fails it, the email check reports nothing instead of guessing.

## Get the fix, not just the finding

Most header findings have the same cure on every site, so `siterisk` can write it for you in the format your host uses:

```bash
siterisk example.com --fix-for pages     # Cloudflare Pages or Netlify: a _headers file
siterisk example.com --fix-for vercel    # vercel.json
siterisk example.com --fix-for nginx
siterisk example.com --fix-for apache    # .htaccess
```

```
/*
  Strict-Transport-Security: max-age=31536000; includeSubDomains
  X-Frame-Options: SAMEORIGIN
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()
  Content-Security-Policy-Report-Only: default-src 'self'
```

Only headers that are safe to add as they are get switched on. A strict Content-Security-Policy can break a working site, so it is offered in report-only mode: the browser tells you what it would have blocked and blocks nothing, until you have tuned it. Findings a settings file cannot fix (cookies, mixed content, email records) are counted and left to you.

## Options

```
siterisk <url> [options]

  --deep              Also look for files that should never be public.
  --json              Print the result as JSON.
  --fail-on <level>   Exit with code 1 at this level or worse: high (default), medium, low, none.
  --fix-for <host>    Print the settings that fix the header findings: pages, vercel, nginx, apache.
  --no-email          Skip the email spoofing check.
```

## Use it in CI

Add it to a GitHub Actions workflow to check a site after every deploy. The grade and findings appear on the job's summary page, and the job fails when a serious problem shows up:

```yaml
- name: Security check
  uses: velutinous/siterisk@main
  with:
    url: https://staging.example.com
    fail-on: medium
```

It also sets `grade` and `points` outputs for later steps. On any other CI system, use the command line:

```bash
npx github:velutinous/siterisk https://staging.example.com --fail-on medium
```

Exit codes: `0` passed, `1` findings at or above the chosen level, `2` the site could not be scanned.

## Use it from code

```js
import { scan, fixFor } from "siterisk";

const { grade, findings } = await scan("example.com");
const { config } = fixFor(findings, "nginx");   // also exported: the settings that fix the header findings
```

## Use it responsibly

The default scan is passive. It requests the page the way a browser would, plus `security.txt`, looks up the domain's public email records in DNS, and reads what comes back.

`--deep` requests a handful of specific file paths. Only run it on sites you own or have written permission to test. `siterisk` never tries passwords, never sends attack payloads, and never attempts to exploit anything it finds.

## What it is not

A good grade means the common, visible mistakes are absent. It does not mean a site is secure. This tool cannot see your server-side code, your access controls or your business logic, and it is not a substitute for a penetration test.

## Development

```bash
npm test
```

Every check is a pure function of a snapshot of the site, so the tests run without the network. Ideas for new checks are welcome in the [issues](https://github.com/velutinous/siterisk/issues).

## License

[MIT](LICENSE). If it caught something for you, a ⭐ helps other people find it.
