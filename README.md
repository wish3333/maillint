# MailLint

**Free SPF, DKIM & DMARC checker for any domain — in the browser, no account, no backend.**

- 🌐 **Web tool (live):** https://wish3333.github.io/maillint/
- 🔒 **Privacy policy:** https://wish3333.github.io/maillint/privacy.html
- 🧩 **Chrome extension source:** [`extension/`](extension/) (Manifest V3, load unpacked)

MailLint answers one question: *is this domain's email set up so its mail reaches the
inbox?* Paste a domain and it reads the public DNS records, explains in plain English
what is wrong, and drafts the exact records to paste into your DNS host.

## What it checks

| Area | What you get |
| --- | --- |
| **SPF** | The full lookup tree — every `include`, `a`, `mx`, `ptr`, `exists` and `redirect`, recursed with loop detection, counted against the **10-DNS-lookup limit** (and the 2-void-lookup limit), with the per-include cost that pushes you over. |
| **DKIM** | Common selectors probed for each domain, key type and length, revoked or weak keys, missing selectors. |
| **DMARC** | Policy (`none` / `quarantine` / `reject`), `pct`, `rua`/`ruf`, alignment mode, subdomain policy, plus a ready-to-paste starter record. |
| **Hygiene** | MX, MTA-STS, TLS-RPT, BIMI, DNSSEC-adjacent signals, and the Gmail/Yahoo bulk-sender requirements. |

Each finding has a severity, an explanation and a copyable fix. The result is a single
letter grade with a score breakdown, so you can see progress as you fix things.

## How it works (and what it never does)

- Every DNS query goes straight from **your browser** to Cloudflare's public resolver
  (`https://cloudflare-dns.com/dns-query`, JSON API), with Google Public DNS
  (`https://dns.google/resolve`) as a fallback. Only the domain name is sent.
- There is **no server, no account, no analytics, no cookie, no logging** of the domains
  you check. Everything is static files — the site is served by GitHub Pages.
- Queries are cached in memory, and hard-capped per check so a pathological zone cannot
  hang the page.
- The extension asks for `activeTab`, `storage`, `alarms`, `notifications` and host
  permission only for the two DNS resolvers. No content scripts, no background reading of
  your tabs, no mail access.

## Repo layout

```
index.html, privacy.html,      the web tool (static; this folder is the GitHub Pages root)
spf-lookup-limit.html,
dmarc-policy-guide.html,
styles.css, app.js, engine.js  UI + the audit engine
icons/, og.png                 favicons and the social card
sitemap.xml, robots.txt        SEO plumbing
extension/                     the Chrome extension (MV3), same engine in extension/lib/engine.js
```

`engine.js` at the root and `extension/lib/engine.js` are kept byte-for-byte identical.

## Run it locally

```bash
python3 -m http.server 8000     # then open http://localhost:8000/
```

No build step, no dependencies, no bundler. For the extension: open
`chrome://extensions`, enable **Developer mode**, **Load unpacked** → select `extension/`.

## Notes

- The grade is a heuristic, not a guarantee of deliverability: reputation, content and
  sending volume matter too. It reads public DNS only — it never sends mail and never
  changes your records.
- MailLint is an independent project, not affiliated with Google, Microsoft, Yahoo or any
  mail provider.
