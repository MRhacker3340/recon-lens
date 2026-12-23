<p align="center">
  <img src="docs/logo.png" width="120" alt="Recon Lens logo">
</p>

<h1 align="center">Recon Lens</h1>

<p align="center">
  A side-panel browser extension for <b>authorized</b> web pentesting and bug bounty recon.<br>
  Open a page, press <b>Scan page</b>, and get a severity-ordered list of things worth a closer look.
</p>

<p align="center">
  Chrome · Brave · Edge · Firefox &nbsp;|&nbsp; Manifest V3 &nbsp;|&nbsp; nothing to install, no tracking, nothing runs until you click
</p>

---

## What it does

When you start testing a web app, you usually do the same first-pass checks on every page: read the JavaScript for keys and API routes, look at the security headers and cookies, check whether URL parameters are reflected, look for leftover HTML comments, pull old URLs from the Wayback Machine, and so on. Recon Lens does that first pass for the page you have open and puts the results in a panel next to the site, so you can keep browsing while you read them.

It is a **triage tool**, not a scanner. It only looks at the page you are on, it sends very few requests, and every finding is a *candidate* that you then confirm by hand (for example in Burp Suite).

<p align="center">
  <img src="docs/side-panel.png" width="380" alt="Recon Lens side panel showing findings from the test lab">
  &nbsp;&nbsp;
  <img src="docs/devtools-panel.png" width="420" alt="Recon Lens DevTools capture panel">
</p>
<p align="center"><sub>Left: the side panel after scanning the included test lab (all secrets there are fake). Right: the DevTools capture tab.</sub></p>

### Features at a glance

| Tab | What you get |
|---|---|
| **Findings** | **Scan page** runs every single-page check. Results are one card per issue, **High → Medium → Low**, with Info notes folded away. Click a severity to filter, search, open a card for **Reveal**, **Copy** and **Not useful**. From the second scan on it marks what it sees **for the first time** on the site. |
| **Recon** | Page inventory (links, hosts, parameter names, forms, hidden inputs, S3 URLs already on the page), technology clues, HTML comments, and a **Wayback archive** lookup for the whole host. |
| **Code** | Up to 100 scripts (also ones the page already removed): **keys** in 17 formats (masked), **API endpoints** with their method, routes, WebSockets, GraphQL operations, internal and staging addresses. **Exposed source maps are rebuilt** into the original files, checked for keys and API paths, and searchable. **Old libraries** with known issues, **Next.js page list** and server actions. |
| **Headers** | A graded **security-header audit**, **cookie flags**, and **login tokens kept in localStorage / sessionStorage** (masked). |
| **Tests** | *Only reads the page:* reflections, **DOM XSS helper**, **login & redirect check**. *Sends requests:* **character test** (which of `' " < >` come back unchanged, and whether that matters where they land), **two-account access test**, **CORS probe**, **Supabase tables** open without login. XSS findings say whether the page's **CSP** would stop a script. |
| **Notes** | Per-site notes saved locally, full sanitized JSON/CSV export, and a dedicated findings-only JSON export. |
| **DevTools → Recon Lens** | Press **Record** and reload: captures the app's real API calls as endpoint templates (`/users/{id}`), flags likely **IDOR** candidates, and exports endpoint lists. |

### How findings are graded

Grades are deliberately conservative:

- **High:** a CORS policy that reflects any origin *with* credentials, an `alg:none` JWT, or a high-confidence secret (for example an AWS key or GitHub token in a script).
- **Medium:** a parameter reflected inside a script or event handler, a session-looking cookie without HttpOnly, a medium-confidence secret.
- **Low / Info:** missing or weak headers, version banners, technology hints. These are usually out of scope on their own, so you can hide Info with one click.

Treat everything as a lead to verify, not a confirmed vulnerability.

---

## Install

### Option A: download a release (easiest)

1. Go to the [**Releases**](../../releases) page and download `Recon-Lens-v<version>.zip`.
2. Unzip it somewhere **permanent** (for example `Documents/Recon-Lens`). The browser loads the extension from that folder every time it starts, so don't delete or move it afterwards.
3. Follow the browser steps below, using the `chrome/` or `firefox/` folder from the zip.

### Option B: build from source

You need `git` and a POSIX shell (Linux, macOS, WSL or Git Bash on Windows).

```sh
git clone https://github.com/MRhacker3340/recon-lens.git
cd recon-lens
./build.sh
```

This creates `dist/chromium/` and `dist/firefox/`, each with the right `manifest.json`. (The repository root has no `manifest.json` of its own, so you can't load the root folder directly.)

### Chrome, Brave, Edge (any Chromium browser)

1. Open `chrome://extensions` (Brave: `brave://extensions`, Edge: `edge://extensions`).
2. Turn on **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the **`chrome`** folder from the zip, or **`dist/chromium`** if you built from source. The dialog shows folders only, so you won't see the files inside.
4. Click the puzzle-piece icon in the toolbar and **pin** Recon Lens (the violet magnifier).

> **"Manifest file is missing"** means you picked the folder one level too high. Select the folder that directly contains `manifest.json`.

### Firefox

1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on** and choose `manifest.json` inside the `firefox` folder (or `dist/firefox`).
3. Firefox removes temporary add-ons when it restarts. Load it again after a restart. A permanent install needs the add-on to be signed by Mozilla, which this repository doesn't do.

### Updating

Replace the folder with the new version (or `git pull && ./build.sh`), then click the reload ↻ button on the extension's card. The version is shown in the panel header.

---

## How to use it

1. **Open the page you want to test** and click the Recon Lens toolbar icon. A panel opens on the right and **stays open while you browse**.
2. If a bar at the top says *Allow the panel to follow the tab*, click **Allow** once. This lets the panel switch to the new page when you navigate.
3. On **Findings**, press **Scan page**. The first time, the browser asks for access to the site (and to cookie *metadata*). Allow it. The scan covers the page, headers, cookies, storage, technology, comments, reflections, scripts and source maps. If scripts come from other sites, it tells you to allow those in the Code tab.
4. **Read the findings list.** Each item says what was found, where (file, line, header or parameter) and what to check next.
5. **Dig into a tab** for the full detail:
   - **Code:** **List scripts** shows which sites would be contacted, **Allow and scan** reads them. **Reveal** shows a secret on screen only (never saved or exported).
   - **Recon:** press **Search archive.org** to pull the host's historical URLs from the Wayback Machine, grouped into interesting files (`.bak`, `.sql`, `.env`, `.zip`…), admin/API/debug paths, and URLs with parameters.
   - **Tests, two accounts:** use two accounts you own. Press **Record as A** and open A's private pages, press **Switch to B**, log in as B in the same tab and open a page, then **Test as B**. It refuses to run while the session is still A's.
   - **Tests, DOM XSS helper:** put a unique value in the address (`?q=rlens123`) and press **Reload and watch**.
   - **Tests, character test:** open a page with parameters in the address and press **Test characters**, or type parameter names. It is logged out and reads only the server's answer, so "not tested" never means "safe".
   - **Tests, Supabase:** after a scan it shows the project and table names found in the site's code. Tick the box only if the database is in scope.
   - **Tests, reflections and CORS:** add a URL parameter with a unique value (for example `?q=rlens123`) and reload to see where it is reflected. Pick an API URL and run the **CORS** probe; **Copy curl** gives the command to confirm it manually.
   - **Headers:** the full response headers with a grade for each security header, plus the cookie flag table.
6. **Capture the app's real traffic:** open DevTools (F12) → **Recon Lens** tab → **Record**, then use the app normally. You get a deduplicated list of endpoints with parameter names, and paths with IDs flagged as IDOR candidates. Copy the list or export it as JSON.
7. **Keep notes** in **Notes** (saved per site in your browser), and export results or findings as JSON.

### Practice on the included test lab

`testlab/lab.py` is a small, deliberately vulnerable website that triggers every feature: fake secrets and JWTs, reflections, comments, weak headers and cookies, an exposed source map, CORS misconfigurations and real API calls. Each page lists exactly what Recon Lens should report there.

```sh
python3 testlab/lab.py --local      # http://127.0.0.1:8098 (site) + :8099 (second "CDN" origin)
```

Open http://127.0.0.1:8098/, scan a few pages and compare with the table on each page. **Stop it with Ctrl+C afterwards**: it reflects input unescaped and allows any CORS origin on purpose.

---

## Permissions and privacy

Recon Lens asks for as little as possible up front and requests the rest only when you click the button that needs it.

| Permission | When | Why |
|---|---|---|
| `activeTab`, `scripting` | always | Read the DOM of the page you clicked the icon on. |
| `storage` | always | Your notes, history and settings, kept locally in this browser profile (not synced). |
| `sidePanel` | always (Chromium) | Show the side panel. |
| Site access (`http://*/*`, `https://*/*`) | **optional**, asked on first scan, per site | Fetch the page's scripts and headers, run the CORS probe. |
| `cookies` | **optional**, asked on first scan | Read cookie **flags**. The two-account test also compares a one-way digest of the session cookies in memory, to be sure you really switched accounts. |
| `tabs` | **optional** | Let the panel follow the active tab across navigations. |
| `web.archive.org` | **optional** | The Wayback lookup. |

What it will **not** do:

- **No background network activity:** inspection and network requests start only after you choose an action. The background service worker only opens the panel.
- **No cookies sent, with one exception:** requests carry no cookies and no referrer, so results are what a visitor sees. The exception is the two-account test, which has to send account B's own login.
- **Two-account test limits:** GET only, about two requests a second, only to the hosts you list, never links that look like logout/delete unless you tick them. Recorded answers and tokens stay in memory and are dropped when you press Stop or close the panel.
- **Page watchers are temporary:** the access test and DOM helper add a small script to that one site while they run, then remove it.
- **No cookie values:** they are never shown, saved, copied or exported.
- **History without secrets:** per site it stores fingerprints of findings and the API paths it saw, in this browser. **Notes → Forget** deletes it.
- **Revealed secrets stay on screen:** the full value of a secret is shown only when you click Reveal. It is kept out of exports and storage (covered by tests).
- **No email or phone harvesting:** it doesn't collect them, guess paths or brute-force anything, and it doesn't probe S3 buckets. S3 URLs are only listed if they already appear on the page.
- **Supabase check:** uses only the public browser key found in the site's own code, asks whether a row is visible, and downloads none. Admin (`service_role`, `sb_secret_`) keys are reported and never used.
- **Original source stays in memory:** it is shown with secrets masked, never saved or exported, and dropped when you leave the site.
- **No telemetry:** it doesn't send analytics anywhere.

Network requests start only after you choose an action: one GET of the page for headers; up to 100 script GETs (5 MB each, no query strings); one GET per referenced `.map` file (up to 25 MB each); one CORS `OPTIONS` + `GET`; one Wayback Machine query; the two-account test's repeats as described above; the character test's one GET per parameter (up to 15); one `HEAD` per Supabase table (up to 40).

---

## Development

```
analyze.js        page/script analysis (secrets, endpoints, headers, reflections, …), pure functions
sidepanel.*       the side-panel UI
access.js         two-account test: scope, comparison and verdicts, pure functions
access-ui.js      two-account test and DOM helper in the panel
hook-*.js         temporary page watchers; bridge.js passes their events to the panel
theme.js          light / dark / system
csp.js            would a script run under the page's policy, pure functions
sources.js        source maps and Next.js page lists, pure functions
libs.js           old-library check; libs-data.js is generated by tools/update-libs.py
probe.js          character test and Supabase logic, pure functions; probe-ui.js sends the requests
third-party/      licence and notice of the bundled library list
panel.*           DevTools capture tab (devtools.html/js register it)
background.js     service worker: opens the panel
manifest.*.json   per-browser manifests, copied to dist/*/manifest.json by build.sh
icons/            icons + make_icons.py (redraws them, needs Pillow)
tests/            unit tests (node:test, no dependencies)
testlab/          vulnerable lab, lab check, real-browser end-to-end test
```

```sh
npm test                              # unit tests (Node 18+)
node testlab/labcheck.mjs             # with the lab running: checks analyze.js against it
node testlab/e2e.mjs                  # real headless Chromium + the built extension + the lab
                                      # needs `chromium` on PATH and ports 8098/8099/9335 free
./release.sh <folder>                 # builds Recon-Lens-v<version>.zip (chrome/, firefox/, lab, INSTALL.md)
```

The end-to-end test builds the extension, opens the lab, runs a full scan, the CORS probe and the archive lookup, and checks the panel against the lab's expected results. It also checks that no raw secret is ever shown and that there are no JS errors. Add `--screenshot file.png` to save the panel.

Contributions are welcome. If a change adds a permission, a new kind of request or new collected data, say so in the pull request: keeping the extension minimal and click-driven is a design goal.

---

## Credits

The list of vulnerable library versions comes from [Retire.js](https://github.com/RetireJS/retire.js) (Apache License 2.0), trimmed for size. It is a snapshot: run `tools/update-libs.py` to refresh it. No lookup is sent anywhere.

---

## Legal

Use Recon Lens **only on systems you own or are explicitly authorized to test**, such as a bug bounty program's in-scope assets under its rules, or a pentest with written permission. You are responsible for how you use it. The findings are heuristics and may contain false positives.
