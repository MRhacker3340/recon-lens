# Recon Lens v@VERSION@

![Recon Lens](recon-lens.png)

Recon Lens is a side-panel browser extension for **authorized** web pentesting and bug bounty work. It does a findings-first scan of the current page:
- JS secrets (masked), endpoints, old libraries, and original code from exposed source maps
- a graded security-header audit and cookie flags
- XSS helpers (reflections, characters, DOM, CSP), a two-account access test, login, CORS and Supabase checks
- the Wayback archive for the host
- HTML comments and a DevTools network capture

Use it only on targets you are allowed to test.

## What's in this folder

| Folder / file | Use |
|---|---|
| `chrome/` | Load this in **Chrome, Brave, Edge** (any Chromium browser) |
| `firefox/` | Load this in **Firefox** |
| `test-lab/lab.py` | Optional deliberately-vulnerable practice site (needs Python 3) |

## Install: Chrome / Brave / Edge

1. **Copy this whole folder to a permanent place on the laptop** (e.g. `Documents\Recon-Lens`). Don't load it straight from the network share: the browser reads the files from that path every time it starts, so the extension breaks whenever the share is offline.
2. Open `chrome://extensions` (Brave: `brave://extensions`, Edge: `edge://extensions`).
3. Turn on **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select the **`chrome`** folder itself. The dialog shows folders only, so you won't see `manifest.json`; that's normal.
5. Pin it: click the puzzle-piece icon in the toolbar, then the pin next to **Recon Lens** (the violet magnifier with a radar).

If you see "Manifest file is missing", you selected the wrong folder. Select `chrome`, not the folder above it.

## Install: Firefox

1. Copy this folder to the laptop.
2. Open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on**, and choose `firefox/manifest.json`.
3. Firefox removes temporary add-ons when it restarts, so repeat after a restart.

## First use

1. Open the target page and click the toolbar icon. A panel opens on the right and stays open while you browse.
2. If a bar at the top says *Allow the panel to follow the tab*, click **Allow** once.
3. Press **Scan page** on the **Findings** tab and allow access to the site when asked. Findings appear by severity.
   - **High / Medium** are candidates. Confirm them in Burp before reporting.
   - **Info** items (missing headers, versions) are usually out of scope on their own.
4. The other tabs:
   - **Recon:** web archive, comments, technology.
   - **Code:** scripts, original source with search, API paths, old libraries. **List scripts** then **Allow and scan** adds script sites you have not allowed yet.
   - **Headers:** header audit, cookies.
   - **Tests:** the top group only reads the page; the bottom group sends requests to the target.
   - **Notes:** local notes, full JSON/CSV export, and findings-only JSON export.
5. Network capture: open DevTools (F12), go to the **Recon Lens** tab, click **Record**, then reload the page.

## Updating

1. Replace the `chrome` folder with the new version's `chrome` folder.
2. On the extensions page, click the reload ↻ icon on the card. The panel header shows the version.

## Practice lab (optional)

```sh
python3 test-lab/lab.py --local
```

Then open http://127.0.0.1:8098/. Every page lists what the extension should find. All secrets in the lab are fake. The lab is deliberately vulnerable, so stop it with Ctrl+C when you're done.

## Privacy / safety

- Inspection and network requests start only after you choose an action.
- Requests from the extension never carry your cookies, except the two-account test, which has to send account B's login.
- Revealed secrets are shown on screen only. They are never saved or exported.
