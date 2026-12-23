// End-to-end: real Chromium + the real extension + the vulnerable lab.
// Usage: node testlab/e2e.mjs        (needs /usr/bin/chromium and python3; ports 8098/8099/9335 free)
// The test build moves the optional permissions into required ones so no permission prompt appears.
import { spawn, execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const LAB = "http://127.0.0.1:8098";
const PORT = 9335;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const work = mkdtempSync(join(tmpdir(), "recon-lens-e2e-"));
const children = [];
const cleanup = () => {
  for (const c of children) try { c.kill("SIGTERM"); } catch { /* already gone */ }
  rmSync(work, { recursive: true, force: true });
};
process.on("exit", cleanup);

// 1. build + test manifest
execFileSync(join(root, "build.sh"), { stdio: "ignore" });
const ext = join(work, "ext");
cpSync(join(root, "dist/chromium"), ext, { recursive: true });
const manifest = JSON.parse(readFileSync(join(ext, "manifest.json"), "utf8"));
manifest.host_permissions = manifest.optional_host_permissions;
manifest.permissions = [...manifest.permissions, ...manifest.optional_permissions];
delete manifest.optional_host_permissions;
delete manifest.optional_permissions;
writeFileSync(join(ext, "manifest.json"), JSON.stringify(manifest));

// 2. lab + browser
children.push(spawn("python3", [join(root, "testlab/lab.py"), "--local"], { stdio: "ignore" }));
for (let i = 0; i < 40; i++) {
  try { if ((await fetch(`${LAB}/`)).ok) break; } catch { /* starting */ }
  await sleep(250);
}
children.push(spawn("chromium", ["--headless=new", "--no-sandbox", `--user-data-dir=${join(work, "profile")}`,
  `--disable-extensions-except=${ext}`, `--load-extension=${ext}`, `--remote-debugging-port=${PORT}`, "about:blank"], { stdio: "ignore" }));
let extId = "";
for (let i = 0; i < 60 && !extId; i++) {
  await sleep(250);
  try {
    const list = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
    extId = list.find((t) => t.type === "service_worker" && t.url.includes("background.js"))?.url.split("/")[2] || "";
  } catch { /* browser starting */ }
}
if (!extId) throw new Error("extension service worker did not start");

async function open(url) {
  const t = await (await fetch(`http://127.0.0.1:${PORT}/json/new?${encodeURIComponent(url)}`, { method: "PUT" })).json();
  const ws = new WebSocket(t.webSocketDebuggerUrl);
  let id = 0;
  const pending = new Map();
  const errors = [];
  ws.onmessage = (m) => {
    const d = JSON.parse(m.data);
    if (d.id && pending.has(d.id)) pending.get(d.id)(d);
    if (d.method === "Runtime.exceptionThrown") errors.push(d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text);
  };
  await new Promise((r) => (ws.onopen = r));
  const send = (method, params = {}) => new Promise((r) => { const i = ++id; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
  await send("Runtime.enable");
  const evaluate = async (expression) => (await send("Runtime.evaluate", { expression, awaitPromise: true, userGesture: true, returnByValue: true })).result?.result?.value;
  return { send, evaluate, errors, close: () => ws.close() };
}

const labTab = await open(`${LAB}/shop?id=1001&userId=42&q=labmarker&country_code=IN&access_token=secret123`);
await sleep(2500);
const panel = await open(`chrome-extension://${extId}/sidepanel.html`);
await sleep(1500);
const text = (id) => panel.evaluate(`document.getElementById(${JSON.stringify(id)})?.innerText || ""`);
const click = (id) => panel.evaluate(`document.getElementById(${JSON.stringify(id)}).click()`);
async function waitFor(id, done, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const t = await text(id);
    if (done.test(t)) return t;
    await sleep(300);
  }
  return text(id);
}
const captured = {};
// innerText leaves out hidden panels and closed cards, and a leak check must not miss those
const reveal = (p) => p.evaluate(`document.querySelectorAll(".tab-panel").forEach((x) => { x.hidden = false; }); document.querySelectorAll("details").forEach((x) => { x.open = true; })`);
const capture = async (step, ids) => {
  captured[step] = {};
  await reveal(panel);
  for (const id of ids) captured[step][id] = await text(id);
  captured[step].__body = await panel.evaluate("document.body.innerText");
  await panel.evaluate(`document.querySelector('[role="tab"][aria-selected="true"]').click()`);
};

// archive.org is slow: it gets its own tab and panel, and runs while the other checks go on
await open(`${LAB}/nohead`);
await sleep(800);
const archiveTab = await panel.evaluate(`chrome.tabs.query({}).then((t) => t.find((x) => x.url.endsWith("/nohead")).id)`);
const archivePanel = await open(`chrome-extension://${extId}/sidepanel.html?tab=${archiveTab}`);
await sleep(800);
const archiveDone = (async () => {
  const read = () => archivePanel.evaluate(`document.getElementById("archive-status").innerText`);
  await archivePanel.evaluate(`document.getElementById("archive-button").click()`);
  let t = "";
  for (const end = Date.now() + 65_000; Date.now() < end && !/returned|No archived|busy|did not answer|Could not reach|failed/.test(t); await sleep(500)) t = await read();
  return t;
})();
// opened now, because a new tab takes the focus and the main panel follows it
const tab = await open(`${LAB}/next?q=labmarker`);
await sleep(800);
const nextTab = await archivePanel.evaluate(`chrome.tabs.query({}).then((t) => t.find((x) => x.url.includes("/next?")).id)`);
const side = await open(`chrome-extension://${extId}/sidepanel.html?tab=${nextTab}`);
const tools = await open(`chrome-extension://${extId}/panel.html`);
await fetch(`http://127.0.0.1:${PORT}/json/list`).then((r) => r.json()).then((l) => fetch(`http://127.0.0.1:${PORT}/json/activate/${l.find((t) => t.url.includes("/shop?")).id}`));
await sleep(500);

console.log("target:", await text("target-host"));
await click("scan-button");
console.log("scan:", await waitFor("scan-status", /Scan finished/, 90_000));
// new pages in their own tab with a pinned panel, in parallel with the rest
const sideDone = (async () => {
  const read = (id) => side.evaluate(`document.getElementById("${id}").innerText`);
  const run = async (button, status, done, ids, step) => {
    await side.evaluate(`document.getElementById("${button}").click()`);
    for (const end = Date.now() + 45_000; Date.now() < end && !done.test(await side.evaluate(`document.getElementById("${status}").textContent`)); ) await sleep(300);
    await reveal(side);
    captured[step] = { __body: await side.evaluate("document.body.innerText") };
    for (const id of ids) captured[step][id] = await read(id);
  };
  await run("scan-button", "scan-status", /Scan finished/, ["findings", "scripts-results"], "next");
  await tab.send("Page.navigate", { url: `${LAB}/chars?raw=one&enc=two&waf=three&js=four&hand=five` });
  await sleep(1500);
  await run("chars-button", "chars-status", /^Sent|not granted|looks like/, ["chars-results", "chars-status", "findings"], "chars");
  return side.errors;
})();
const shotArg = process.argv.indexOf("--screenshot");
async function screenshot(file, panel_ = panel, width = 420) {
  await panel_.send("Emulation.setDeviceMetricsOverride", { width, height: 1100, deviceScaleFactor: 1, mobile: false });
  await sleep(300);
  const shot = await panel_.send("Page.captureScreenshot", { format: "png" });
  writeFileSync(file, Buffer.from(shot.result.data, "base64"));
  await panel_.send("Emulation.clearDeviceMetricsOverride");
}
if (shotArg > 0) {
  await screenshot(process.argv[shotArg + 1]);
  // every tab in both themes: <file>-<theme>-<tab>.png
  for (const theme of ["light", "dark"]) {
    await click("theme-button");
    for (const tab of ["overview", "recon", "js", "headers", "tests", "notes"]) {
      await click(`tab-${tab}`);
      await screenshot(process.argv[shotArg + 1].replace(".png", `-${theme}-${tab}.png`));
    }
    await click("tab-overview");
  }
  await click("theme-button");
  await screenshot(process.argv[shotArg + 1].replace(".png", "-devtools.png"), tools);
}
await capture("scan", ["findings", "inventory-status", "reflections-status", "technology-status", "inventory-results", "scripts-results", "source-results", "headers-results", "cookies-results", "storage-results", "annotations-results", "reflections-results"]);

await panel.evaluate(`(() => { const s = document.getElementById("cors-url"); const o = document.createElement("option");
  o.value = "${LAB}/api/users/42"; o.textContent = o.value; s.append(o); s.value = o.value; })()`);
await click("cors-button");
console.log("cors:", await waitFor("cors-status", /cookies|failed|granted/i, 30_000));
await capture("cors", ["findings", "cors-results"]);

for (const [step, path] of [["secure", "/secure"], ["redirect", "/redirect"]]) {
  await labTab.send("Page.navigate", { url: `${LAB}${path}` });
  await sleep(2500); // panel follows the navigation (tabs.onUpdated) and resets
  await click("headers-button");
  await waitFor("headers-status", /cookie-free GET|failed|granted/i, 20_000);
  await capture(step, ["headers-results", "target-host"]);
}

// two accounts: record as A, prove it refuses while still A, then test as B
await panel.evaluate(`document.querySelector('[data-tab="tests"]').click()`);
await labTab.send("Page.navigate", { url: `${LAB}/as/a` });
await sleep(1200);
await click("access-a-button");
const recorded = await waitFor("access-status", /· 7 request/, 15_000);
console.log("access:", recorded);
await click("access-b-button");
await sleep(300);
await click("access-run-button");
captured.access = { "same-account": await waitFor("access-status", /still account A|Done/, 10_000) };
// still A, but with a new session and token: must never be reported as a real bug
await labTab.send("Page.navigate", { url: `${LAB}/as/a2` });
await sleep(1200);
await click("access-run-button");
captured.access.unproven = await waitFor("access-status", /Done/, 30_000);
await capture("rotated", ["findings"]);
const rotatedQuiet = !/(?:HIGH|MEDIUM)\s+Account B/.test(captured.rotated.findings);
await labTab.send("Page.navigate", { url: `${LAB}/as/b` });
await sleep(1200);
if (shotArg > 0) await screenshot(process.argv[shotArg + 1].replace(".png", "-access.png"));
await click("access-run-button");
console.log("access:", await waitFor("access-status", /Done/, 30_000));
await capture("access2", ["access-results", "findings"]);
captured.access = { ...captured.access2, ...captured.access };
if (shotArg > 0) await screenshot(process.argv[shotArg + 1].replace(".png", "-access2.png"));
await click("access-stop-button");

await labTab.send("Page.navigate", { url: `${LAB}/dom?name=labnamevalue&safe=labsafevalue&item=labitemvalue&term=lab term/value&back=/shop/labback&next=/secure?from=labnext` });
await sleep(1200);
await click("inventory-button");
await waitFor("inventory-status", /extracted/, 10_000);
await click("dom-button");
await waitFor("dom-status", /Watched|failed|granted/, 15_000);
await capture("dom", ["dom-results", "findings"]);
const domQuiet = !/\?safe|\?term is put/.test(captured.dom.findings) && (captured.dom.findings.match(/Message listener without/g) || []).length === 2;
const hooksGone = (await panel.evaluate("chrome.scripting.getRegisteredContentScripts().then((l) => l.length)")) === 0;
const logoutNotSent = !/idor\/logout/.test(captured.access["access-results"]);

// single-page navigation keeps the results; leaving the site and coming back restores them
await labTab.send("Page.navigate", { url: `${LAB}/shop?id=1` });
await sleep(2500);
await click("inventory-button");
await waitFor("inventory-status", /extracted/, 20_000);
await labTab.evaluate('history.pushState({}, "", "/shop/other")');
await sleep(800);
const keptAfterRoute = /user_id = 42/.test(await text("inventory-results")) && /Results are from/.test(await text("results-page"));
await labTab.send("Page.navigate", { url: LAB.replace("127.0.0.1", "localhost") });
await sleep(1500);
const emptyElsewhere = !(await text("inventory-results"));
await labTab.send("Page.navigate", { url: `${LAB}/shop?id=1` });
await sleep(1500);
const restored = /user_id = 42/.test(await text("inventory-results"));

// all six tabs must fit, also in a narrow panel
let tabsFit = true;
for (const width of [320, 360, 420]) {
  await panel.send("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: false });
  await sleep(150);
  for (const name of ["overview", "recon", "js", "headers", "tests", "notes"]) tabsFit &&= await panel.evaluate(`document.getElementById("tab-${name}").click(), document.documentElement.scrollWidth <= innerWidth && [...document.querySelectorAll(".tabs span")].every((x) => x.scrollWidth <= x.parentElement.clientWidth && x.getBoundingClientRect().right <= innerWidth)`);
}
await panel.send("Emulation.clearDeviceMetricsOverride");
panel.errors.push(...await sideDone);
captured.archive = { "archive-status": await archiveDone };
console.log("archive:", captured.archive["archive-status"].slice(0, 120));

// 3. compare
const { expect, forbidden } = await (await fetch(`${LAB}/expected.json`)).json();
let failures = 0;
for (const [ok, what] of [[tabsFit, "nothing sticks out sideways on any tab at 320, 360 and 420 px"], [rotatedQuiet, "account A with a fresh token is not reported as high or medium"], [domQuiet, "safe DOM uses are not reported"], [hooksGone, "page watchers are removed afterwards"], [logoutNotSent, "logout link was not repeated"], [keptAfterRoute, "results survive a single-page navigation"], [emptyElsewhere, "another site starts empty"], [restored, "results come back when returning to the site"]]) {
  if (!ok) failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${what}`);
}
for (const [step, id, pattern] of expect) {
  const ok = new RegExp(pattern, "is").test(captured[step]?.[id] || "");
  if (!ok) failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  [${step}] ${id} ~ /${pattern}/`);
}
for (const secret of forbidden) {
  const leaked = Object.entries(captured).filter(([, ids]) => Object.values(ids).some((t) => t.includes(secret))).map(([s]) => s);
  if (leaked.length) failures++;
  console.log(`${leaked.length ? "FAIL" : "PASS"}  raw secret never shown: ${secret.slice(0, 6)}…${leaked.length ? ` (leaked in ${leaked.join(",")})` : ""}`);
}
const tracked = /secure/.test(captured.secure["target-host"]) && /shop/.test(captured.redirect["target-host"] + captured.redirect["headers-results"]);
if (!tracked) failures++;
console.log(`${tracked ? "PASS" : "FAIL"}  panel followed the tab across navigations (${captured.secure["target-host"]} → ${captured.redirect["target-host"]})`);
if (panel.errors.length) { failures++; console.log("FAIL  panel JS errors:", panel.errors); } else console.log("PASS  no JS errors in the panel");
console.log(`\n${failures ? `${failures} FAILURE(S)` : "ALL E2E CHECKS PASSED"}`);
if (process.argv.includes("--dump")) console.log(JSON.stringify(captured, null, 2));
process.exit(failures ? 1 : 0);
