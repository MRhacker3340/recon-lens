# Recon Lens

<img src="icons/icon-128.png" width="64" alt="Recon Lens icon">

Formerly "Kali HQ Page Inspector" (renamed 2026-12-16).

Standalone browser extension source shared in Kali HQ. Actions are user-triggered and limited to the currently open page. It does not crawl or run in the background. An optional Kali HQ connection sends data only after an explicit scope-check or upload click. Notes persist only when explicitly saved in the browser's local extension storage.

## Layout (v0.2.0)

Clicking the toolbar icon opens a **side panel** (Chrome/Brave/Edge; a sidebar in Firefox) that stays open while you browse and follows the active tab (it asks once for the optional `tabs` permission to see tab URLs after navigation). Tabs: **Overview** (Scan page + severity-ordered findings with Copy findings), **Recon** (inventory, technology, comments, archive), **JS** (scripts, secrets, endpoints, source maps), **Headers** (header audit, cookie flags), **Tests** (reflections, CORS), **HQ** (notes, export, Kali HQ). **Scan page** asks once for site access (+ cookie metadata) and runs inventory → headers → cookies → technology → comments → reflections → scripts → source maps. Findings are deliberately conservative: missing headers and versions are Info; reflections in script/event-handler context and session cookies without HttpOnly are Medium candidates; CORS reflection with credentials, `alg:none` JWTs and high-confidence secrets are High candidates to confirm in Burp.

## Features

- **Page inventory:** extracts current-page links, query parameter names, form actions/field names, and script URLs; groups hosts; flags HTTP references from HTTPS pages; lists parameter names (Copy as wordlist) and hidden-input `name = value` pairs (values capped at 200 chars; sensitive-looking names masked with an on-screen Reveal); and identifies S3 URLs already present in page links. It does not probe buckets or guess paths. Likely-sensitive query values, URL credentials, and fragments are redacted in displayed/exported URLs.
- **Security headers (Headers tab):** one cookie-free `GET` (body discarded, redirects followed and the final URL reported). Shows **every response header with its value** (decided by Akash, 2026-12-16) and grades them: CSP quality (`unsafe-inline` without nonce/hash/`strict-dynamic`, `unsafe-eval`, `*`/`https:`/`data:` in script-src, missing object-src/base-uri, Report-Only only), HSTS max-age < 6 months / includeSubDomains / preload, X-Frame-Options vs CSP frame-ancestors, nosniff, Referrer-Policy (`unsafe-url` flagged), Permissions-Policy, COOP, CORP, page-level ACAO, and version disclosure in Server / X-Powered-By / X-AspNet-Version / Via. It is an unauthenticated view: logged-in responses can differ.
- **Cookie flags:** on explicit action, requests optional cookie and current-host permissions, then reports cookie names and security attributes only. The cookie `value` property is discarded immediately; values are never displayed, saved, or exported.
- **JavaScript review:** first lists current-page script URLs and origins; a separate click requests host access before fetching up to 25 scripts. Files are fetched without cookies or referrers, without query strings, capped at 1 MB each, and not followed across redirects. The review reports passive endpoint and GraphQL-operation clues, source-map references, and client-side API/sink counts. A separate **Check referenced .map files** click (host permission first) sends one cookie-free GET per referenced map URL (max 25, first 2 KB read) and reports EXPOSED when it is a 200 JSON source map. Secret indicators show type, confidence, a masked match, line/column, and source; a per-row **Reveal** button shows the full value in the panel only (decided by Akash, 2026-12-16). Raw values are never saved, exported, or uploaded. Endpoint groups have **curl / ffuf / nuclei** copy buttons. Revealed JWTs get a **Decode** button: offline base64url decode of header + claims with flags (alg-none, symmetric-alg, expired, no-exp, kid/jku/x5u, privileged claims); the signature is never verified or sent anywhere and decoded claims are not stored. These are heuristics, not vulnerability confirmation.
- **Web archive (Recon tab):** like `waybackurls`: one CDX query for the **whole host** (`host/*`, collapsed, max 2,000 rows, 60 s timeout because archive.org is slow), static files dropped, then grouped into interesting files (.json/.bak/.sql/.env/.zip/...), admin/api/debug paths, URLs with parameters, and parameter names, each with Copy. Sensitive query values are redacted. Timeouts and 429/503 are reported as such.
- **Technology clues:** detects a limited set of frameworks/CMSs from visible DOM markers, generator metadata, and script URL paths. It makes no extra requests; versions are reported only when exposed and may be inaccurate.
- **HTML comments/meta:** comment text (max 100, 200 chars each) tagged todo/fixme/url/path/debug/credential-like (credential-like masked with Reveal). Empty comments and React/Next.js SSR markers (`$`, `/$`) are hidden as framework noise. No requests.
- **Parameter reflections:** for current-URL parameter values of 3+ chars, reports where they appear in the DOM (text, attribute, URL attribute, inline script), ranked high/medium/low. No requests. The DOM is already decoded, so encoding is a hint only; confirm in Burp with a marker.
- **CORS probe (Tests tab):** one `OPTIONS` (the read-only preflight method) and one cache-busted `GET`, no cookies. Verified in Chrome: extension GET/HEAD requests carry **no** `Origin` header, OPTIONS carries the extension's origin, so the OPTIONS result shows whether the server reflects arbitrary origins (with `Allow-Credentials: true` = High). No POST is sent. **Copy curl** gives the Burp/curl confirmation with `Origin: https://evil.example`.
- **DevTools panel ("Recon Lens" tab in DevTools):** press **Record** to capture the page's real requests via `devtools.network`. Keeps method, path template (`/users/{id}`), status, content type, request header **names**, query and JSON/form body **parameter names**, and sanitized URLs. Header values, cookies, `authorization`/`x-api-key`/`x-csrf-token`, sensitive-looking names, and response bodies are never kept. Static files are skipped, same-site only by default, capped at 2,000 requests. Paths with `{id}` are flagged as IDOR candidates. Copy endpoints / nuclei list, or export JSON (HQ import auto-detects it).
- **Auto scope badge (opt-in, off by default):** a checkbox in the Kali HQ card. Turning it on requests the optional `tabs` permission; turning it off removes it. While on, a background worker sends **the hostname of every http(s) tab you visit** (never the path or query) to **your own Kali HQ** `/api/ext/scope`, caches each answer for 10 minutes, and shows IN / OUT / !? (conflict) / ? on the toolbar icon. This is the only background activity in the extension.
- **Local notes:** saves a note, tags, and confidence level per site in local extension storage when explicitly requested. Do not put credentials or sensitive personal data in notes.
- **JSON/CSV export:** sanitized results for the current page plus the findings list. Notes are excluded unless **Include the loaded note** is checked.
- **Kali HQ integration:** stores the HQ HTTPS origin, a separate `hqext_` token, and target name in this browser profile's `storage.local`. The user may explicitly check the current host's scope or upload collected sanitized results; local notes are excluded from uploads. The token can only access the scope and import endpoints, not scans, findings, or jobs.

The extension uses text-only DOM rendering. Apart from the opt-in auto scope badge, it makes no request to a target or Kali HQ when opened; it only caches the active tab metadata and saved local settings. Every extraction or network action is tied to its own button and requests only the permissions needed for that action. It never exposes cookie values, imports cookies, actively discovers S3 buckets, guesses/tests file paths, or extracts raw emails, phone numbers, or token values. It is intended for authorized assessments.

## Connect to Kali HQ

1. In Kali HQ **Settings**, create a **Page Inspector extension** token and copy it; it is displayed once.
2. In the panel's **HQ** tab, enter the trusted HQ HTTPS origin, an existing target folder name, and the `hqext_` token, then select **Save connection** and grant that origin's optional host permission.
3. Use **Check scope** or **Send results to HQ** when needed. Uploads are explicit, local notes are omitted, a scope **conflict** (one HQ target includes the host, another excludes it) is shown as a warning, uploads whose page host is outside the chosen target's scope are stored with a warning, and the server stores exports under `data/targets/<target>/imports/page-inspector/`.

The token remains in this browser profile's extension `storage.local`, not browser sync. Revoke it from HQ Settings if the extension profile is lost or the token needs to be invalidated.

## Explicit exclusions and rationale

- **Cookie value extraction/import/export is excluded:** cookie values can be bearer credentials. Displaying, copying, or importing them could expose sessions or enable account takeover. The extension requests the optional `cookies` permission only after a click and only for the current host, then keeps metadata/flags without reading or retaining values.
- **Active S3 discovery and guessed-path checks are excluded:** testing guessed bucket names or paths sends requests beyond resources the user already opened and can turn into unauthorized resource enumeration. The inventory only reports S3 URLs and paths already present in the current page; it does not test whether they are accessible.
- **Raw email, phone, and token extraction is excluded:** bulk collection or export can expose personal information and authentication material. Secret matches are masked by default with an on-screen-only Reveal; email and phone values are not collected.

**Secret reveal is on-screen only:** the raw value is held as a non-enumerable field, so it is dropped by the copies kept in `collected`, JSON/CSV exports, and HQ uploads (covered by tests). Use it only on authorized targets to validate a key.

Endpoint and parameter observations may be included in the sanitized export, but there are no one-click copy-to-fuzzer or wordlist actions. Hidden input values, raw comments, and meta contents are not collected.

For Kali HQ integration, create the separate Page Inspector token in HQ Settings and enter it only with the trusted HQ HTTPS origin. The server stores only its SHA-256 hash. A self-signed certificate on the LAN `:8443` address must be trusted by the browser first; otherwise use the Tailscale HTTPS name with a valid certificate. The extension never disables TLS verification or sends the token over HTTP.

These are intentional data-minimization and scope boundaries, not unfinished buttons. Keep them intact during review. If proposing a change, document the permissions, data collected, and network requests first, and prefer a current-page, explicit-action alternative that avoids exposing reusable credentials or personal data.

## Icon

`icons/make_icons.py` draws the icon (lens + radar sweep) and writes 16/32/48/128 px; rerun it after changing the design.

## Install

```sh
./build.sh                               # -> dist/chromium and dist/firefox, each with a real manifest.json
./build.sh /home/kali/kali-hq-extension  # also refresh the folder Chrome loads
```

- **Chrome / Brave / Edge:** `chrome://extensions` → Developer mode → **Load unpacked** → select the `dist/chromium` folder (or the refreshed folder). Pick the folder; the file dialog does not show files. After an update, click the reload ↻ icon on the card.
- **Firefox:** `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on** → choose `dist/firefox/manifest.json`.


## Tests

Run the local, dependency-free unit tests with:

```sh
npm test
```

`npm test` is the supported runner; the directory form `node --test tests/` is not used by this project.
The portal integration is covered by `scripts/test-page-inspector.py`; interactive browser permission and live-page flows still require manual testing in each supported browser.

## Test lab

`testlab/lab.py` is a deliberately vulnerable local site that exercises every feature: reflections, comments, hidden
inputs, cookie flags, missing headers, a redirect, a HEAD-405 page, fake secrets/JWTs in inline and CDN scripts, an
exposed and a missing source map, CORS reflect/wildcard/allowlist endpoints, and real API calls for the DevTools panel.
Every page shows a table of what the extension should report.

```sh
python3 browser-extension/testlab/lab.py          # site :8098 + second "CDN" origin :8099 on all interfaces
python3 browser-extension/testlab/lab.py --local  # 127.0.0.1 only
node browser-extension/testlab/labcheck.mjs       # (lab running, --local ok) checks analyze.js against the lab
node browser-extension/testlab/e2e.mjs            # real headless Chromium + extension + lab (starts its own lab; ports 8098/8099/9335 free)
```

`e2e.mjs` builds the extension, grants its optional permissions in a throwaway test copy, opens the lab page and the panel, runs Scan page, CORS, archive, then navigates to `/secure` and `/redirect`, and checks the panel output against the lab's `/expected.json` (every planted bug found, no raw secret ever shown, panel follows the tab, no JS errors). `--screenshot file.png` saves the panel at side-panel width.

All secrets are fake. The lab reflects input unescaped and allows any CORS origin, so stop it with Ctrl+C after testing.
