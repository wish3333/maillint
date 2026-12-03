# MailLint — extension package

Manifest V3 Chrome extension. Audits SPF, DKIM, DMARC and related DNS records for
the site in the active tab, plus a companion static web tool (the root of this repo).

## Load it

1. Open `chrome://extensions` → enable **Developer mode**.
2. **Load unpacked** → select this folder.
3. Click the MailLint icon on any `https://` page. The popup prefills that domain
   and runs the check.

No build step, no bundler, no dependencies. Edit a file, press the reload arrow
on the extension card.

## Layout

```
manifest.json          MV3 manifest (permissions: activeTab, storage, alarms, notifications)
popup.html/.css/.js    One-click audit UI; renders grade, areas, SPF tree, fixes
lib/engine.js          The whole audit engine (DNS-over-HTTPS, SPF recursion, DMARC, DKIM, scoring)
background.js          Service worker: watchlist monitoring via chrome.alarms + notifications
options.html/.css/.js  Watchlist, schedule, plan state, CSV export
icons/                 16/32/48/128 PNG
```

`lib/engine.js` is shared byte-for-byte with the web tool's `engine.js` (`../engine.js`
in this repo, `../mvp-web/engine.js` in the original project folder). Keep the two
identical after any edit; `python3 tools/validate_extension.py` in the project folder
also checks the manifest, icons and HTML/CSP.

## What the engine actually does

- **DNS**: every query goes to `https://cloudflare-dns.com/dns-query` with
  `Accept: application/dns-json`, falling back to `https://dns.google/resolve` if
  Cloudflare cannot be reached. Only the domain name is sent. An in-memory cache
  makes repeated includes cost nothing, and a hard cap of 160 queries stops a
  pathological zone from hanging the popup.
- **SPF**: tokenises the record, counts the mechanisms that cost a DNS lookup
  (include, a, mx, ptr, exists, redirect), recurses into every include and
  redirect with loop detection and a depth limit, and reports the total against
  the limit of 10, plus void lookups against their limit of 2. The tree keeps the
  per-branch cost, which is what makes a fix decideable.
- **DMARC**: reads `_dmarc.<domain>`, falls back to the organisational domain,
  parses every tag, validates `p` and `pct`, flags missing `rua`, and names the
  report processor when the `rua` host belongs to a known vendor.
- **DKIM**: probes 24 selectors under `_domainkey`, accepts records with or
  without `v=DKIM1` (many providers publish only `k=; p=`), and detects revoked
  keys (`p=` empty) and catch-all zones that answer every selector with a revoked
  record. A miss is reported as *unknown*, not as a failure.
- **Scoring**: SPF 30, DKIM 25, DMARC 30, hygiene 15 (MX, DNSSEC validated flag,
  MTA-STS, BIMI). Grade bands: A+ ≥95, A ≥88, B ≥78, C ≥65, D ≥50, F below.
- **Fixes**: drafts a merged SPF record, a first DMARC record (`p=none` with a
  reporting address) and the next step in the ramp (`p=quarantine; pct=25`).

## Monitoring (the Pro feature)

`background.js` registers a `chrome.alarms` timer (daily by default, weekly or
6-hourly from the options page). On each tick it re-checks every watched domain,
appends to a 30-entry history, updates the toolbar badge to the worst grade, and
raises a notification when the score drops by 5+ or the grade letter worsens.
Everything runs locally: there is no server, so alerts cannot break when a
subscription lapses — and there is nothing to cancel.

`options.js` gates the watchlist at 1 domain (free) / 25 (Pro). The Pro state is
read from `chrome.storage.local.license.plan`; the "Unlock Pro for testing"
button writes that flag. **Replace it with a real licence check (ExtensionPay or
Lemon Squeezy) before selling Pro** — a client-side flag is not an entitlement.

## Verified

Run from the parent folder (`work/global-tool/`):

```
node --check mvp-extension/popup.js            # every JS file
python3 tools/validate_extension.py            # manifest, icons, CSP, file refs
node tests/engine.test.js                      # live DNS, invariants
NODE_PATH=<jsdom> node tools/ui_test.js        # popup + options rendering, 19 checks
NODE_PATH=<jsdom> node tools/web_test.js       # static site rendering, links, assets
```

`tests/engine.test.js` prints one line per domain:

```
google.com      79 B  SPF:ok(1/10)  DKIM:none  DMARC:reject  MX:1  q:31  F:3
github.com      86 B  SPF:ok(10/10) DKIM:cm,google,k1,k2,s1,s2,selector1  ...
```

The SPF lookup counts were cross-checked against an independent Python
implementation on 14 domains and matched exactly.

## Known limits (deliberate)

- No inbox placement test, no blocklist checks, no DMARC aggregate report
  parsing. All three need a message or a mail feed, which would break the "no
  account, nothing uploaded" promise.
- DKIM selectors cannot be enumerated from DNS; custom selectors must be entered
  by hand.
- Interactive checks need one of two DoH endpoints to be reachable (Cloudflare
  1.1.1.1, then Google Public DNS as a fallback). Some corporate networks block
  both; the popup then shows a resolver error.
