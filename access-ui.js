// "Tests" tab: two-account access test and DOM watcher. All captured data stays in this page's memory.
import { classifyAccess, gradeRows, hasObjectId, identifiesUser, isAuthHeader, looksRisky, parseScope, scopeAllows } from "./access.js";
import { sanitizeUrl } from "./analyze.js";

const MAX_RECORDED = 300;
const REPLAY_GAP_MS = 400; // about two requests a second, B and visitor together
const DOM_WATCH_MS = 6_000;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Runs in the page, so the request carries the page's own origin and the logged-in account's cookies.
async function replayInPage(url, headers, credentials) {
  try {
    const response = await fetch(url, { headers, credentials, cache: "no-store", signal: AbortSignal.timeout(15_000) });
    return { status: response.status, body: (await response.text()).slice(0, 300_000) };
  } catch (error) {
    return { status: 0, body: "", error: String(error?.message || error).slice(0, 120) };
  }
}

export function setupTests({ api, byId, bindAction, activeTab, collected, setStatus, addGroup, clear, fetchPolicies, pageOf }) {
  let test = null; // { phase: "A"|"B"|"testing", tabId, origin, scope, records: Map, authA, authB, sessionA }
  let dom = null; // { tabId, flows, listeners }

  async function injectWatcher(id, hook, origin) {
    await removeWatcher(id);
    await api.scripting.registerContentScripts([
      { id: `${id}-bridge`, js: ["bridge.js"], matches: [`${origin}/*`], runAt: "document_start", persistAcrossSessions: false },
      { id, js: [hook], matches: [`${origin}/*`], runAt: "document_start", world: "MAIN", persistAcrossSessions: false },
    ]);
  }
  async function removeWatcher(id) {
    const ids = [id, `${id}-bridge`];
    const present = (await api.scripting.getRegisteredContentScripts({ ids })).map((script) => script.id);
    if (present.length) await api.scripting.unregisterContentScripts({ ids: present });
  }

  // Changes when a different account logs in. Digest of session-looking cookies, kept in memory only.
  async function sessionDigest(url) {
    if (!await api.permissions.contains({ permissions: ["cookies"] })) return "";
    const cookies = (await api.cookies.getAll({ url })).filter((c) => c.httpOnly || /sess|sid|auth|token|jwt/i.test(c.name));
    if (!cookies.length) return "";
    const text = cookies.map((c) => `${c.name}=${c.value}`).sort().join(";");
    return [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)))].join(",");
  }

  function onNet(event) {
    if (!test || test.phase === "testing" || typeof event.url !== "string" || !scopeAllows(event.url, test.scope)) return;
    const headers = Object.entries(event.headers || {}).slice(0, 50).map(([name, value]) => [String(name).toLowerCase(), String(value)]);
    const auth = headers.filter(([name]) => isAuthHeader(name));
    const seen = test.phase === "A" ? test.authA : test.authB;
    for (const [name, value] of auth) seen.set(`${new URL(event.url).host} ${name}`, value);
    if (test.phase === "A" && typeof event.body === "string" && event.body && event.status >= 200 && event.status < 300
      && (test.records.has(event.url) || test.records.size < MAX_RECORDED)) {
      const known = test.records.get(event.url);
      test.records.set(event.url, {
        url: event.url,
        status: event.status,
        body: event.body,
        headers: Object.fromEntries(headers.filter(([name]) => !isAuthHeader(name))),
        // The page's own mode: forcing cookies onto a cross-site API that answers "allow any site" makes the browser block it.
        credentials: ["omit", "same-origin", "include"].includes(event.credentials) ? event.credentials : "same-origin",
        authNames: auth.map(([name]) => name),
        selected: known ? known.selected : !looksRisky(event.url),
      });
    }
    renderAccess();
  }

  function onDom(event) {
    if (!dom) return;
    const text = (value, max = 300) => String(value ?? "").slice(0, max);
    if (event.flow && dom.flows.length < 300) {
      const { source, sink, type, at, inPath, encoded, wholeUrl } = event.flow;
      dom.flows.push({ source: text(source, 100), sink: text(sink, 60), type: text(type, 10), at: text(sanitizeUrl(at) || at), inPath: Boolean(inPath), encoded: Boolean(encoded), wholeUrl: Boolean(wholeUrl) });
    } else if (event.listener && dom.listeners.length < 100) {
      const { checksOrigin, native, code, at } = event.listener;
      dom.listeners.push({ checksOrigin: Boolean(checksOrigin), native: Boolean(native), code: text(code), at: text(sanitizeUrl(at) || at) });
    }
  }

  api.runtime.onMessage?.addListener((message, sender) => {
    if (typeof message?.reconLens !== "string") return;
    let event;
    try {
      event = JSON.parse(message.reconLens);
    } catch {
      return;
    }
    // The page can forge events, so each one only counts for the tab being tested.
    if (event?.kind === "net" && sender.tab?.id === test?.tabId) onNet(event);
    if (event?.kind === "dom" && sender.tab?.id === dom?.tabId) onDom(event);
  });

  function renderAccess() {
    const list = byId("access-list");
    const records = test ? [...test.records.values()] : [];
    byId("access-b-button").disabled = test?.phase !== "A" || !records.length;
    byId("access-run-button").disabled = test?.phase !== "B";
    byId("access-stop-button").disabled = !test;
    if (test?.phase === "A") setStatus("access-status", `Recording as account A · ${records.length} request(s). Open the pages that show A's private data.`, "good");
    list.replaceChildren(...records.map((record) => {
      const label = document.createElement("label");
      label.className = "check-label";
      const box = document.createElement("input");
      box.type = "checkbox";
      box.checked = record.selected;
      box.addEventListener("change", () => { record.selected = box.checked; });
      const name = document.createElement("span");
      name.className = "finding-evidence";
      name.textContent = `${hasObjectId(record.url) ? "★ " : ""}${sanitizeUrl(record.url)}${looksRisky(record.url) ? " · may change data" : ""}`;
      label.append(box, name);
      return label;
    }));
  }

  async function startA() {
    const tab = activeTab();
    const origin = new URL(tab.url).origin;
    // First await: keeps the click's permission to show the prompt.
    if (!await api.permissions.request({ origins: [`${origin}/*`], permissions: ["cookies"] })) throw new Error("Site access was not granted; nothing was recorded.");
    const box = byId("access-scope");
    if (!box.value.trim()) box.value = new URL(tab.url).hostname;
    const scope = parseScope(box.value);
    if (!scopeAllows(tab.url, scope)) throw new Error("This page's own host is not in your list of hosts to test.");
    test = { phase: "A", tabId: tab.id, origin, scope, records: new Map(), authA: new Map(), authB: new Map(), sessionA: "" };
    clear(byId("access-results"));
    await injectWatcher("recon-lens-net", "hook-net.js", origin);
    await api.tabs.reload(tab.id);
    renderAccess();
  }

  async function switchToB() {
    test.sessionA = await sessionDigest(`${test.origin}/`);
    test.phase = "B";
    renderAccess();
    setStatus("access-status", "Now, in the same tab: log out, log in as account B, and open one or two pages. Then press Test as B.", "warn");
  }

  async function runAsB() {
    const { tabId, origin, scope } = test;
    const tab = await api.tabs.get(tabId);
    if (!tab.url || new URL(tab.url).origin !== origin) throw new Error(`Go back to ${origin} in the tested tab first.`);
    const jobs = [...test.records.values()].filter((record) => record.selected && scopeAllows(record.url, scope));
    if (!jobs.length) throw new Error("Tick at least one request.");
    // Testing A against A would call everything a bug, so make sure the account really changed.
    const digest = await sessionDigest(`${origin}/`);
    const logins = [...test.authB].filter(([key]) => identifiesUser(key.split(" ")[1]));
    if (logins.some(([key, value]) => test.authA.get(key) === value)) throw new Error("The page still sends account A's login token. Log in as B and open a page.");
    if (!logins.length && digest && digest === test.sessionA) throw new Error("The session cookies are still account A's. Log out and log in as B.");

    const run = test;
    run.phase = "testing";
    renderAccess();
    const send = async (url, headers, credentials) => {
      const [answer] = await api.scripting.executeScript({ target: { tabId }, world: "MAIN", func: replayInPage, args: [url, headers, credentials] });
      await sleep(REPLAY_GAP_MS);
      return answer?.result || { status: 0, body: "", error: "no answer" };
    };
    const rows = [];
    try {
      for (const [index, job] of jobs.entries()) {
        if (test !== run) break; // Stop pressed
        setStatus("access-status", `Testing ${index + 1} of ${jobs.length}…`);
        const host = new URL(job.url).host;
        const login = {};
        const missing = [];
        for (const name of job.authNames) {
          const value = run.authB.get(`${host} ${name}`);
          if (value) login[name] = value;
          else missing.push(name);
        }
        const asB = missing.length
          ? { status: 0, body: "", error: `B's ${missing.join(", ")} was not seen; open a page that uses it` }
          : await send(job.url, { ...job.headers, ...login }, job.credentials);
        const visitor = asB.status >= 200 && asB.status < 300 ? await send(job.url, job.headers, "omit") : null;
        rows.push({ url: sanitizeUrl(job.url), objectId: hasObjectId(job.url), statusB: asB.status, statusVisitor: visitor?.status ?? null, ...classifyAccess(job, asB, visitor, job.url) });
      }
    } finally {
      if (test === run) run.phase = "B";
    }
    if (test !== run) return; // stopped: keep its message
    const { proven, rows: graded } = gradeRows(rows);
    const order = ["open", "part", "error", "public", "own", "blocked"];
    const words = { open: "B CAN READ A's DATA", part: "B GETS PART OF IT", public: "public", own: "B gets different data", blocked: "blocked", error: "not tested" };
    graded.sort((a, b) => order.indexOf(a.verdict) - order.indexOf(b.verdict));
    collected.pageUrl = sanitizeUrl(tab.url);
    collected.access = graded;
    const results = byId("access-results");
    clear(results);
    addGroup(results, `RESULTS · ${graded.length}`, graded.map((row) => `${words[row.verdict]} · ${row.url} · ${row.detail}`));
    renderAccess();
    const open = graded.filter((row) => row.verdict === "open").length;
    setStatus("access-status", `Done · ${open} request(s) gave B account A's data.${proven ? " Confirm by hand that the data is private to A before reporting."
      : " I could not confirm that the account changed, because no request was refused or gave B different data. Also record a page that differs per user, such as the profile."}`,
      open || !proven ? "warn" : "good");
  }

  async function stop() {
    test = null;
    await removeWatcher("recon-lens-net");
    renderAccess();
    setStatus("access-status", "Stopped. Recorded answers and tokens were dropped from memory.", "");
  }

  async function watchDom() {
    const tab = activeTab();
    const origin = new URL(tab.url).origin;
    if (!await api.permissions.request({ origins: [`${origin}/*`] })) throw new Error("Site access was not granted; nothing was watched.");
    dom = { tabId: tab.id, flows: [], listeners: [] };
    try {
      await injectWatcher("recon-lens-dom", "hook-dom.js", origin);
      await api.tabs.reload(tab.id);
      setStatus("dom-status", "Page reloaded. Watching for a few seconds…");
      await sleep(DOM_WATCH_MS);
    } finally {
      await removeWatcher("recon-lens-dom");
    }
    const { flows, listeners } = dom;
    dom = null;
    const unique = (rows) => [...new Map(rows.map((row) => [JSON.stringify(row), row])).values()];
    collected.pageUrl = sanitizeUrl(tab.url);
    collected.dom = { page: pageOf(tab.url), flows: unique(flows), listeners: unique(listeners) };
    await fetchPolicies(tab).catch(() => {}); // for the "would it run" line; without it the finding says "not checked"
    const results = byId("dom-results");
    clear(results);
    addGroup(results, `ADDRESS VALUES REACHING CODE · ${collected.dom.flows.length}`, collected.dom.flows.map((f) => `${f.source} → ${f.sink}${f.type === "request" ? ` · ${f.inPath ? "in the path" : "in the query"}${f.encoded ? ", encoded" : ""}` : ""} · ${f.at}`));
    addGroup(results, `MESSAGE LISTENERS · ${collected.dom.listeners.length}`, collected.dom.listeners.map((l) => `${l.native ? "handler not readable" : l.checksOrigin ? "mentions the origin" : "NO ORIGIN CHECK"} · ${l.at} · ${l.code}`));
    const hasInput = /[?#]./.test(tab.url);
    setStatus("dom-status", `Watched one page load; no payload was sent.${hasInput ? "" : " The address has no ? or # values: add one like ?q=reconlens1 and run again."}`, hasInput ? "good" : "warn");
  }

  bindAction("access-a-button", "access-status", startA);
  bindAction("access-b-button", "access-status", switchToB);
  bindAction("access-run-button", "access-status", runAsB);
  byId("access-stop-button").addEventListener("click", () => { void stop(); }); // works while a test is running
  bindAction("dom-button", "dom-status", watchDom);
  renderAccess();
  // A recorder left over from a closed panel has nobody listening: remove it.
  void Promise.all([removeWatcher("recon-lens-net"), removeWatcher("recon-lens-dom")]).catch(() => {});
}
