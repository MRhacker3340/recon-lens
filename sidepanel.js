import {
  archiveHostSearchUrl,
  auditSecurityHeaders,
  buildFindings,
  classifyCors,
  classifyArchiveRows,
  isNoiseComment,
  archiveSnapshotUrl,
  analyzeCookieFlags,
  classifyComment,
  decodeJwt,
  detectTechnologies,
  extractJsEndpoints,
  extractParameterNames,
  formatEndpoints,
  findMessageListenerCandidates,
  findReferences,
  findSecretIndicators,
  findSourceMapReference,
  analyzeClientSideHints,
  isS3Reference,
  isSourceMapBody,
  pageRequestUrl,
  rankReflection,
  sanitizeUrl,
  sanitizeExportData,
  secretKey,
  sensitiveParameter,
  analyzeLoginUrl,
  findLoginUrls,
  isRedirectParameter,
  maskSecrets,
} from "./analyze.js";
import { setupTests } from "./access-ui.js";
import { setupProbes } from "./probe-ui.js";
import { parsePolicies } from "./csp.js";
import { findLibraries, GLOBAL_PATHS, librariesFromGlobals, mergeLibrary } from "./libs.js";
import { findSupabase, mergeSupabase, supabaseTarget } from "./probe.js";
import { findServerActions, nextRoutes, parseSourceMap, searchSources } from "./sources.js";

const api = globalThis.browser || globalThis.chrome;
const MAX_SCRIPTS = 100;
const MAX_SCRIPT_ORIGINS = 20;
const MAX_SCRIPT_BYTES = 5_000_000;
const SCRIPT_FETCHES = 4; // parallel downloads
const collected = {
  pageUrl: "",
  inventory: null,
  headers: null,
  cookies: null,
  indicators: null,
  archive: null,
  technologies: null,
  endpoints: null,
  sourceMaps: null,
  clientHints: null,
  clientCandidates: null,
  jwtFlags: null,
  references: null,
  storage: null,
  access: null,
  dom: null,
  logins: null,
  redirects: null,
  loginUrls: null,
  news: null,
  csp: null,
  reflections: null,
  reflectionsPage: null,
  libraries: null,
  nextRoutes: null,
  serverActions: null,
  supabase: null,
  supabaseResults: null,
  survival: null,
  annotations: null,
  note: null,
};
let cachedTab = null;
let cachedTabError = null;
let scanning = false;
const pinnedTabId = Number(new URLSearchParams(location.search).get("tab")) || null;
let pendingScriptReview = null;
// Unmasked secrets, by finding key. Memory only: never put these in `collected`, storage or an export.
let rawValues = new Map();
let scriptReport = null; // everything read from scripts so far, masked, plus the public Supabase key. Memory only
let originalFiles = []; // source text rebuilt from source maps. Memory only, dropped when you leave the site
let severityFilter = "";
let probes = null;
const toggledCards = new Map(); // finding id -> open or closed by hand
let hiddenFindings = new Set();
let running = 0; // actions in progress; the target must not change under them
let missedRefresh = false;
let blockedScripts = 0;
const savedSites = new Map(); // results of other tabs/sites, restored when you come back
const MAX_SAVED_SITES = 10;

function isWebUrl(value) {
  return /^https?:\/\//i.test(value || "");
}

// The side panel stays open across navigation and tab switches, so the target is tracked, not cached once.
async function refreshTab(tabId = null) {
  if (running) {
    missedRefresh = true;
    return;
  }
  try {
    let tab = null;
    if (pinnedTabId) tab = await api.tabs.get(pinnedTabId);
    else if (tabId) tab = await api.tabs.get(tabId);
    else {
      [tab] = await api.tabs.query({ active: true, currentWindow: true });
      if (tab && tab.url && !isWebUrl(tab.url) && tab.url.startsWith(location.origin)) {
        // Panel opened as a normal tab: use the most recently used web tab instead of itself.
        const tabs = await api.tabs.query({ currentWindow: true });
        tab = tabs.filter((t) => isWebUrl(t.url)).sort((a, b) => (b.lastAccessed || 0) - (a.lastAccessed || 0))[0] || tab;
      }
    }
    const before = siteKey(cachedTab);
    const changed = (tab?.url || "") !== (cachedTab?.url || "");
    cachedTab = tab || null;
    cachedTabError = null;
    if (siteKey(cachedTab) !== before) await onSiteChanged(before);
    else if (changed) onPageChanged();
  } catch (error) {
    cachedTabError = error;
  }
  renderTarget();
}

function renderTarget() {
  const host = byId("target-host");
  const banner = byId("tabs-access");
  if (cachedTab?.url && isWebUrl(cachedTab.url)) {
    host.textContent = sanitizeUrl(cachedTab.url).replace(/^https?:\/\//, "");
    host.title = sanitizeUrl(cachedTab.url);
    banner.hidden = true;
  } else if (cachedTab && !cachedTab.url) {
    host.textContent = "Tab URL not visible";
    banner.hidden = false;
  } else {
    host.textContent = cachedTab?.url ? "Not a web page" : "No page selected";
    banner.hidden = true;
  }
}

function siteKey(tab) {
  return tab?.url && isWebUrl(tab.url) ? `${tab.id}|${new URL(tab.url).origin}` : "";
}

// Another tab or another site: put its results aside and bring back any earlier ones for the new site.
async function onSiteChanged(previousKey) {
  const results = [...document.querySelectorAll(".results:not([data-keep])")];
  const statuses = [...document.querySelectorAll(".status:not([data-keep])")];
  if (previousKey) {
    savedSites.delete(previousKey);
    savedSites.set(previousKey, {
      collected: { ...collected },
      rawValues,
      scriptReport,
      // rows of the source viewer hold the original files, so they are not kept
      results: results.map((node) => (node.id === "source-results" ? [] : [...node.children])),
      statuses: statuses.map((node) => [node.textContent, node.className]),
    });
    if (savedSites.size > MAX_SAVED_SITES) savedSites.delete(savedSites.keys().next().value);
  }
  const saved = savedSites.get(siteKey(cachedTab));
  for (const key of Object.keys(collected)) collected[key] = saved ? saved.collected[key] : null;
  rawValues = saved ? saved.rawValues : new Map();
  scriptReport = saved ? saved.scriptReport : null;
  originalFiles = [];
  toggledCards.clear();
  results.forEach((node, i) => node.replaceChildren(...(saved ? saved.results[i] : [])));
  statuses.forEach((node, i) => {
    [node.textContent, node.className] = saved ? saved.statuses[i] : ["", "status"];
  });
  onPageChanged();
  await loadHiddenFindings();
  renderFindings();
}

// Same site, new address (single-page apps do this constantly): keep the results, drop what was tied to the old page.
function onPageChanged() {
  pendingScriptReview = null;
  byId("scripts-scan-button").disabled = true;
  byId("sourcemaps-button").disabled = !collected.sourceMaps?.length;
  resetCorsOptions();
  byId("source-search").disabled = !originalFiles.length;
  probes?.refresh();
  const scanned = collected.pageUrl && cachedTab?.url && collected.pageUrl !== sanitizeUrl(cachedTab.url);
  byId("results-page").textContent = scanned ? `Results are from ${collected.pageUrl}` : "";
}

const hiddenKey = () => `recon-lens-hidden:${new URL(cachedTab.url).origin}`;

async function loadHiddenFindings() {
  hiddenFindings = new Set();
  if (!cachedTab?.url || !isWebUrl(cachedTab.url)) return;
  const key = hiddenKey();
  hiddenFindings = new Set((await api.storage.local.get(key))[key] || []);
}

const historyKey = () => `recon-lens-history:${new URL(cachedTab.url).origin}`;

// Compares a finished scan with everything seen on this site before. The first scan only sets the starting point.
async function compareWithHistory() {
  const key = historyKey();
  const before = (await api.storage.local.get(key))[key];
  const findings = buildFindings(collected).map((f) => f.id);
  const endpoints = (collected.endpoints?.endpoints || []).filter((e) => e.kind !== "route")
    .map((e) => `${e.method ? `${e.method} ` : ""}${e.url.replace(/[?#].*$/, "")}`)
    .concat((collected.nextRoutes || []).map((route) => `page ${route}`));
  const known = { findings: new Set(before?.findings), endpoints: new Set(before?.endpoints) };
  collected.news = before ? {
    since: before.at,
    findings: findings.filter((id) => !known.findings.has(id)),
    endpoints: [...new Set(endpoints)].filter((e) => !known.endpoints.has(e)),
  } : null;
  await api.storage.local.set({ [key]: {
    at: new Date().toISOString(),
    findings: [...new Set([...known.findings, ...findings])].slice(-2000),
    endpoints: [...new Set([...known.endpoints, ...endpoints])].slice(-2000),
  } });
  const container = byId("news");
  clear(container);
  if (!collected.news) return;
  const { since, endpoints: fresh, findings: freshIds } = collected.news;
  addGroup(container, `FIRST SEEN ON THIS SITE · LAST SCAN ${since.slice(0, 16).replace("T", " ")} UTC`, [
    freshIds.length ? `${freshIds.length} finding(s), marked NEW below` : "No new findings",
    fresh.length ? `${fresh.length} API path(s) or page(s):` : "No new API paths or pages", ...fresh.slice(0, 100)], fresh.join("\n"));
}

async function forgetSite() {
  activeTab();
  await api.storage.local.remove([historyKey(), hiddenKey()]);
  hiddenFindings = new Set();
  collected.news = null;
  clear(byId("news"));
  setStatus("forget-status", "Forgotten. The next scan starts fresh; your note is kept.", "good");
}

async function toggleHidden(finding) {
  if (!hiddenFindings.delete(finding.id)) hiddenFindings.add(finding.id);
  if (hiddenFindings.size) await api.storage.local.set({ [hiddenKey()]: [...hiddenFindings].slice(-1000) });
  else await api.storage.local.remove(hiddenKey());
  renderFindings();
}

function resetCorsOptions() {
  const select = byId("cors-url");
  if (!select) return;
  select.replaceChildren();
  if (!cachedTab?.url || !isWebUrl(cachedTab.url)) return;
  const page = pageRequestUrl(cachedTab.url);
  const option = document.createElement("option");
  option.value = page.href;
  option.textContent = page.href;
  select.append(option);
}

// One prompt per action: plain clicks request (first await, keeps the user gesture); a running
// scan has already requested everything up front, so it only checks.
async function ensure(request) {
  if (!scanning) return api.permissions.request(request);
  if (await api.permissions.contains(request)) return true;
  try {
    return await api.permissions.request(request);
  } catch {
    return false;
  }
}

function byId(id) {
  return document.getElementById(id);
}

function clear(node) {
  node.replaceChildren();
}

function setStatus(id, message, tone = "") {
  const node = byId(id);
  node.textContent = message;
  node.className = `status ${tone}`.trim();
}

function smallButton(label, onClick) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "secondary-button inline-button";
  button.textContent = label;
  button.addEventListener("click", onClick);
  return button;
}

function addGroup(container, title, rows, copyButtons = []) {
  if (!rows.length) return;
  const group = document.createElement("details");
  group.className = "result-group";
  group.open = rows.length <= 40;
  const heading = document.createElement("summary");
  heading.className = "result-title";
  heading.textContent = title;
  const tools = document.createElement("div");
  tools.className = "result-tools";
  for (const { label, text } of (Array.isArray(copyButtons) ? copyButtons : copyButtons ? [{ label: "Copy", text: copyButtons }] : [])) {
    const copy = smallButton(label, async () => {
      try {
        await navigator.clipboard.writeText(text);
        copy.textContent = `${label} copied`;
      } catch {
        copy.textContent = "Copy failed";
      }
    });
    tools.append(copy);
  }
  const list = document.createElement("ul");
  list.className = "result-list";

  for (const row of rows) {
    const item = document.createElement("li");
    if (typeof row === "string") {
      item.textContent = row;
    } else if (row.open) {
      item.append(smallButton(row.label, () => { row.open(item); }));
      if (row.note) item.append(" ", row.note);
    } else if (row.reveal) {
      // Raw value lives only in this closure until clicked; it never enters `collected` or exports.
      const text = document.createElement("span");
      text.textContent = row.label;
      const button = smallButton("Reveal", () => {
        text.textContent = row.reveal();
        button.remove();
        if (row.decode) item.append(" ", smallButton("Decode", () => {
          const decoded = row.decode();
          if (!decoded) {
            setStatus("scripts-status", "The revealed value is not a valid JWT payload.", "warn");
            return;
          }
          const pre = document.createElement("pre");
          pre.textContent = `${JSON.stringify(decoded.header, null, 2)}\n\n${JSON.stringify(decoded.payload, null, 2)}\n\nFlags: ${decoded.flags.join(", ") || "none"}`;
          item.append(pre);
        }));
      });
      item.append(text, " ", button);
    } else {
      const link = document.createElement("a");
      link.className = "result-link";
      link.href = row.href;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = row.label;
      item.append(link);
    }
    list.append(item);
  }
  group.append(heading, ...(tools.children.length ? [tools] : []), list);
  container.append(group);
}

function activeTab() {
  if (!cachedTab?.id || !cachedTab.url) {
    if (cachedTabError) throw new Error("Could not read the active tab.");
    if (cachedTab && !cachedTab.url) throw new Error("This tab's URL is not visible: click Allow at the top, or reopen the panel from the toolbar icon.");
    throw new Error("No web page selected. Switch to the target tab.");
  }
  if (!isWebUrl(cachedTab.url)) throw new Error("Only http(s) pages can be inspected.");
  return cachedTab;
}

function collectPageInventory() {
  const maxLinks = 300;
  const maxScripts = 100;
  const normalize = (value) => {
    try {
      const url = new URL(value, location.href);
      return ["http:", "https:"].includes(url.protocol) ? url.href : "";
    } catch {
      return "";
    }
  };
  const links = [...document.querySelectorAll("a[href]")].map((node) => normalize(node.href)).filter(Boolean);
  const forms = [...document.forms].map((form) => ({
    action: normalize(form.action),
    method: (form.method || "GET").toUpperCase(),
    fields: [...form.elements]
      .filter((field) => field.name)
      .map((field) => {
        const type = field.type || "unknown";
        return {
          name: field.name,
          type,
          ...(type.toLowerCase() === "hidden" ? { value: String(field.value || "").slice(0, 200) } : {}),
        };
      })
      .slice(0, 100),
  }));
  // Tags in the page now, plus scripts it already loaded and removed (lazy chunks, tag managers).
  const loaded = performance.getEntriesByType("resource")
    .filter((entry) => entry.initiatorType === "script" || /\.m?js(?:[?#]|$)/i.test(entry.name))
    .map((entry) => entry.name)
    .filter((name) => !/\.(?:json|png|gif|jpe?g|svg|webp|css)(?:[?#]|$)/i.test(name));
  const scripts = [...document.scripts].filter((script) => script.src).map((script) => script.src)
    .concat([...document.querySelectorAll('link[rel="modulepreload"], link[rel="preload"][as="script"]')].map((link) => link.href), loaded)
    .map(normalize)
    .filter(Boolean);
  const uniqueScripts = [...new Set(scripts)];
  return {
    pageUrl: location.href,
    title: document.title,
    links: links.slice(0, maxLinks),
    linksTruncated: links.length > maxLinks,
    forms,
    scripts: uniqueScripts.slice(0, maxScripts),
    scriptsTruncated: uniqueScripts.length > maxScripts,
  };
}

function collectPageScripts() {
  const maxInlineChars = 250_000;
  const maxScripts = 100;
  const normalize = (value) => {
    try {
      const url = new URL(value, location.href);
      return ["http:", "https:"].includes(url.protocol) ? url.href : "";
    } catch {
      return "";
    }
  };
  // Tags in the page now, plus scripts it already loaded and removed (lazy chunks, tag managers).
  const loaded = performance.getEntriesByType("resource")
    .filter((entry) => entry.initiatorType === "script" || /\.m?js(?:[?#]|$)/i.test(entry.name))
    .map((entry) => entry.name)
    .filter((name) => !/\.(?:json|png|gif|jpe?g|svg|webp|css)(?:[?#]|$)/i.test(name));
  const scripts = [...document.scripts].filter((script) => script.src).map((script) => script.src)
    .concat([...document.querySelectorAll('link[rel="modulepreload"], link[rel="preload"][as="script"]')].map((link) => link.href), loaded)
    .map(normalize)
    .filter(Boolean);
  const uniqueScripts = [...new Set(scripts)];
  const inlineScripts = [];
  let inlineChars = 0;
  let inlineScriptsTruncated = false;
  for (const script of document.scripts) {
    if (script.src || !script.textContent) continue;
    const remaining = maxInlineChars - inlineChars;
    if (remaining <= 0) {
      inlineScriptsTruncated = true;
      break;
    }
    const source = script.textContent.slice(0, remaining);
    inlineScripts.push(source);
    inlineChars += source.length;
    if (source.length < script.textContent.length) {
      inlineScriptsTruncated = true;
      break;
    }
  }
  return {
    scripts: uniqueScripts.slice(0, maxScripts),
    scriptsTruncated: uniqueScripts.length > maxScripts,
    inlineScripts,
    inlineScriptsTruncated,
  };
}

function collectTechnologySignals() {
  const generators = [...document.querySelectorAll('meta[name="generator" i]')]
    .map((meta) => meta.content)
    .filter(Boolean)
    .slice(0, 20);
  const scripts = [...document.scripts]
    .filter((script) => script.src)
    .map((script) => script.src)
    .slice(0, 100);
  const markers = [];
  const root = document.documentElement;
  if (root?.hasAttribute("ng-version")) markers.push(`ng-version=${root.getAttribute("ng-version")}`);
  if (document.getElementById("__NEXT_DATA__")) markers.push("__NEXT_DATA__");
  if (document.querySelector("[data-reactroot]")) markers.push("data-reactroot");
  if (document.querySelector("[data-v-app]")) markers.push("data-v-app");
  for (const element of document.querySelectorAll("[ng-version]")) {
    if (markers.length >= 100) break;
    const version = element.getAttribute("ng-version");
    if (version) markers.push(`ng-version=${version}`);
  }
  return { generators, scripts, markers: [...new Set(markers)] };
}

function collectPageAnnotations() {
  const walker = document.createTreeWalker(document, NodeFilter.SHOW_COMMENT);
  let commentCount = 0;
  let todoCount = 0;
  let fixmeCount = 0;
  let urlMentionCount = 0;
  let truncated = false;
  const comments = [];
  let node;
  while ((node = walker.nextNode())) {
    commentCount += 1;
    if (commentCount > 1000) {
      commentCount = 1000;
      truncated = true;
      break;
    }
    const text = node.data || "";
    todoCount += [...text.matchAll(/\bTODO\b/gi)].length;
    fixmeCount += [...text.matchAll(/\bFIXME\b/gi)].length;
    urlMentionCount += [...text.matchAll(/https?:\/\/[^\s"'<>]+/gi)].length;
    if (comments.length < 100) {
      const trimmed = text.trim();
      comments.push({ text: trimmed.slice(0, 200), truncated: trimmed.length > 200 });
    } else {
      truncated = true;
    }
  }
  const metaNames = [...document.querySelectorAll("meta")]
    .map((meta) => meta.name || meta.getAttribute("property") || meta.httpEquiv || "")
    .filter(Boolean)
    .slice(0, 100);
  return {
    commentCount,
    todoCount,
    fixmeCount,
    urlMentionCount,
    commentsTruncated: truncated,
    comments,
    metaNames: [...new Set(metaNames)],
  };
}

function collectPageReflections() {
  const params = [...new URLSearchParams(location.search).entries()]
    .filter(([, value]) => value.length >= 3)
    .slice(0, 20);
  const hits = [];
  const encodeHtml = (value) => value.replace(/[<>"']/g, (char) => ({
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[char]);
  const matchEncoding = (content, value) => {
    if (content.includes(value)) return false;
    return content.includes(encodeHtml(value)) || content.includes(encodeURIComponent(value));
  };
  for (const [param, value] of params) {
    let hitCount = 0;
    const add = (context, tag = "", attr = "", content = "") => {
      if (hitCount >= 10 || !content) return;
      const encoded = matchEncoding(content, value);
      if (!content.includes(value) && !encoded) return;
      hits.push({ param, context, tag, attr, encoded });
      hitCount += 1;
    };
    const walker = document.createTreeWalker(document, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode()) && hitCount < 10) {
      if (node.parentElement?.closest("script")) continue;
      add("text", "", "", node.nodeValue || "");
    }
    for (const element of document.querySelectorAll("*")) {
      if (hitCount >= 10) break;
      const tag = element.tagName.toLowerCase();
      for (const attribute of element.attributes) {
        if (hitCount >= 10) break;
        const name = attribute.name.toLowerCase();
        const context = ["href", "src", "action"].includes(name) ? "url" : `attr:${name}`;
        add(context, tag, name, attribute.value);
        if (context === "url" && hitCount < 10 && attribute.value.includes(value)) {
          hits.push({ param, context: `attr:${name}`, tag, attr: name, encoded: false });
          hitCount += 1;
        }
      }
    }
    for (const script of document.scripts) {
      if (hitCount >= 10) break;
      if (!script.src) add("script", "script", "", script.textContent || "");
    }
  }
  return { hits };
}

// Login tokens kept in Web Storage. Raw values come back to the panel only to be classified and masked.
function collectWebStorage() {
  const entries = [];
  for (const area of ["localStorage", "sessionStorage"]) {
    try {
      const store = window[area];
      for (let i = 0; i < store.length && entries.length < 300; i += 1) {
        const name = store.key(i);
        entries.push({ area, name, value: String(store.getItem(name)).slice(0, 20_000) });
      }
    } catch {
      // Storage is blocked on this page.
    }
  }
  return { entries };
}

async function extractFromActiveTab(func) {
  const tab = activeTab();
  if (!await ensure({ origins: [originPattern(tab.url)] })) throw new Error("Site access was not granted; nothing was read.");
  const now = await api.tabs.get(tab.id);
  if (now?.url && new URL(now.url).origin !== new URL(tab.url).origin) throw new Error("The tab moved to another site; nothing was read.");
  const [injection] = await api.scripting.executeScript({
    target: { tabId: tab.id },
    func,
  });
  if (!injection?.result) throw new Error("Could not read the active page.");
  return { tab, data: injection.result };
}

function originPattern(value) {
  return `${new URL(value).origin}/*`;
}

function safeInventory(data) {
  const page = new URL(data.pageUrl);
  const links = [...new Set(data.links.map(sanitizeUrl).filter(Boolean))];
  const scripts = [...new Set(data.scripts.map(sanitizeUrl).filter(Boolean))];
  const hostMap = new Map();
  for (const [kind, urls] of [["link", links], ["script", scripts]]) {
    for (const value of urls) {
      const url = new URL(value);
      const host = hostMap.get(url.origin) || {
        origin: url.origin,
        relation: url.origin === page.origin ? "same-origin" : "third-party",
        links: 0,
        scripts: 0,
      };
      host[kind === "link" ? "links" : "scripts"] += 1;
      hostMap.set(url.origin, host);
    }
  }
  const forms = data.forms.map((form) => ({
    action: sanitizeUrl(form.action) || "",
    method: form.method,
    fields: form.fields.map((field) => ({
      name: field.name,
      type: field.type,
      ...(String(field.type).toLowerCase() === "hidden"
        ? { value: sensitiveParameter(field.name) ? "****" : String(field.value || "").slice(0, 200) }
        : {}),
    })),
  }));
  const s3References = [...new Set([...links, ...scripts].filter(isS3Reference))];
  const mixedContent = page.protocol === "https:"
    ? [...new Set([...links, ...scripts].filter((value) => new URL(value).protocol === "http:"))]
    : [];
  const parameters = extractParameterNames(data.pageUrl, data.links, data.forms);
  return {
    pageUrl: sanitizeUrl(data.pageUrl),
    queryParameterNames: [...new Set([...page.searchParams.keys()])],
    parameterNames: parameters.all,
    hiddenFieldNames: parameters.hidden,
    links,
    linksTruncated: data.linksTruncated,
    forms,
    scripts,
    scriptsTruncated: data.scriptsTruncated,
    hosts: [...hostMap.values()].sort((a, b) => a.origin.localeCompare(b.origin)),
    mixedContent,
    s3References,
  };
}

function renderInventory(data) {
  const results = byId("inventory-results");
  clear(results);
  const inventory = safeInventory(data);
  const forms = inventory.forms.map((form, index) => {
    const action = form.action || "(same page or unsupported URL)";
    const names = form.fields.map((field) => `${field.name} (${field.type})${Object.hasOwn(field, "value") ? ` = ${field.value}` : ""}`).join(", ") || "no named fields";
    return `Form ${index + 1}: ${form.method} ${action} · ${names}`;
  });
  const hosts = inventory.hosts.map((host) =>
    `${host.origin} · ${host.relation} · ${host.links} links · ${host.scripts} scripts`);
  collected.pageUrl = inventory.pageUrl;
  collected.inventory = inventory;
  reviewLogins();
  addGroup(results, `PAGE · ${inventory.pageUrl}`, [
    `Title: ${data.title || "(untitled)"}`,
    `Query parameter names: ${inventory.queryParameterNames.join(", ") || "(none)"}`,
  ]);
  addGroup(results, `LINKS · ${inventory.links.length}${inventory.linksTruncated ? " · first 300 shown" : ""}`, inventory.links);
  addGroup(results, `FORMS · ${inventory.forms.length}`, forms);
  addGroup(results, `PARAMETER + FIELD NAMES · VALUES NOT COLLECTED · ${inventory.parameterNames.length}`,
    inventory.parameterNames, inventory.parameterNames.join("\n"));
  // Hidden inputs: value shown; sensitive-looking names masked with an on-screen Reveal (raw kept in the closure only).
  const hiddenRows = [];
  data.forms.forEach((form, f) => form.fields.forEach((field, i) => {
    if (String(field.type).toLowerCase() !== "hidden") return;
    const safe = inventory.forms[f].fields[i].value ?? "";
    const label = `${field.name} = ${safe}`;
    hiddenRows.push(safe === "****" && field.value ? { label, reveal: () => `${field.name} = ${field.value}` } : label);
  }));
  addGroup(results, `HIDDEN INPUTS · ${hiddenRows.length}`, hiddenRows, inventory.hiddenFieldNames.join("\n"));
  addGroup(results, `SCRIPT ASSETS · ${inventory.scripts.length}${inventory.scriptsTruncated ? " · more available" : ""}`, inventory.scripts);
  addGroup(results, "HOSTS · GROUPED", hosts);
  addGroup(results, "MIXED-CONTENT REFERENCES · ALREADY LINKED", inventory.mixedContent);
  addGroup(results, "S3 REFERENCES · ALREADY LINKED · NOT PROBED", inventory.s3References);
}

// Login links and redirect parameters seen so far (page, forms, scripts, or one pasted by hand). Sends nothing.
function reviewLogins(pasted = "") {
  const inventory = collected.inventory;
  const urls = [pasted, cachedTab?.url, ...(inventory?.links || []), ...(inventory?.forms || []).map((form) => form.action), ...(collected.loginUrls || [])].filter(Boolean);
  const logins = new Map((collected.logins || []).map((login) => [login.url, login]));
  const redirects = new Map((collected.redirects || []).map((item) => [item.name, item]));
  for (const url of urls) {
    const login = analyzeLoginUrl(url);
    if (login) logins.set(login.url, login);
    else if (isWebUrl(url)) {
      for (const name of new URL(url).searchParams.keys()) if (isRedirectParameter(name) && !redirects.has(name)) redirects.set(name, { name, where: sanitizeUrl(url) });
    }
  }
  for (const form of inventory?.forms || []) {
    for (const field of form.fields) if (isRedirectParameter(field.name) && !redirects.has(field.name)) redirects.set(field.name, { name: field.name, where: `form ${form.action || "(same page)"}` });
  }
  collected.logins = [...logins.values()];
  collected.redirects = [...redirects.values()];
  const results = byId("login-results");
  clear(results);
  addGroup(results, `LOGIN LINKS · ${collected.logins.length}`, collected.logins.map((login) => `${login.url} · ${login.issues.map((issue) => issue.title).join("; ") || "nothing unusual"}`));
  addGroup(results, `REDIRECT PARAMETERS · ${collected.redirects.length}`, collected.redirects.map((item) => `${item.name} · ${item.where}`));
}

function runLoginCheck() {
  activeTab();
  const pasted = byId("login-url").value.trim();
  if (pasted && !analyzeLoginUrl(pasted)) throw new Error("That is not an OAuth/OpenID login link (it needs client_id and response_type or redirect_uri).");
  reviewLogins(pasted);
  collected.pageUrl ||= sanitizeUrl(cachedTab.url);
  setStatus("login-status", `${collected.logins.length} login link(s), ${collected.redirects.length} redirect parameter(s). Nothing was sent.`, "good");
}

async function runInventory() {
  clear(byId("inventory-results"));
  collected.inventory = null;
  const { data } = await extractFromActiveTab(collectPageInventory);
  renderInventory(data);
  setStatus("inventory-status", "Page inventory extracted locally. Sensitive query values are redacted.", "good");
}

async function readLimitedResponse(response, maxBytes = MAX_SCRIPT_BYTES) {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  const declared = Number(response.headers.get("content-length")) || 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.byteLength;
      if (Math.max(total, declared) > maxBytes) {
        await reader.cancel();
        const error = new Error(`${maxBytes === MAX_SCRIPT_BYTES ? "Script" : "File"} exceeds the ${Math.round(maxBytes / 1e6)} MB size limit.`);
        error.start = new TextDecoder().decode(chunks[0].slice(0, 2048)); // enough to tell what it was
        throw error;
      }
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

async function fetchScript(sourceUrl) {
  const safeUrl = pageRequestUrl(sourceUrl).href;
  const response = await fetch(safeUrl, {
    method: "GET",
    credentials: "omit",
    cache: "no-store",
    redirect: "error",
    referrerPolicy: "no-referrer",
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const contentType = response.headers.get("content-type") || "";
  if (!/(?:javascript|ecmascript|text\/plain|octet-stream)/i.test(contentType)) {
    throw new Error("Response is not identified as JavaScript or plain text.");
  }
  const source = await readLimitedResponse(response);
  return {
    source,
    sourceMapHeader: response.headers.get("sourcemap") || response.headers.get("x-sourcemap") || "",
  };
}

async function listScripts() {
  const results = byId("scripts-results");
  clear(results);
  collected.indicators = null;
  collected.endpoints = null;
  collected.sourceMaps = null;
  collected.clientHints = null;
  collected.clientCandidates = null;
  collected.jwtFlags = null;
  collected.references = null;
  collected.libraries = null;
  collected.nextRoutes = null;
  collected.serverActions = null;
  collected.supabase = null;
  scriptReport = null;
  originalFiles = [];
  clear(byId("source-results"));
  pendingScriptReview = null;
  byId("scripts-scan-button").disabled = true;
  const { tab, data } = await extractFromActiveTab(collectPageScripts);
  const assetUrls = [...new Set(data.scripts)]
    .filter((url) => /^https?:\/\//i.test(url))
    .slice(0, MAX_SCRIPTS);
  const allOrigins = [...new Set(assetUrls.map((url) => new URL(url).origin))];
  const selectedOrigins = allOrigins
    .slice(0, MAX_SCRIPT_ORIGINS);
  const allowedOrigins = new Set(selectedOrigins);
  const selectedAssets = assetUrls.filter((url) => allowedOrigins.has(new URL(url).origin));
  pendingScriptReview = {
    tabUrl: tab.url,
    data,
    selectedAssets,
    selectedOrigins,
    omittedAssets: selectedAssets.length < data.scripts.length,
  };
  collected.pageUrl = sanitizeUrl(tab.url);
  addGroup(
    results,
    `SCRIPT ASSETS · ${selectedAssets.length}`,
    selectedAssets.map(sanitizeUrl).filter(Boolean),
  );
  addGroup(
    results,
    `ORIGINS THAT MAY BE REQUESTED · ${selectedOrigins.length}`,
    selectedOrigins,
  );
  byId("scripts-scan-button").disabled = false;
  setStatus(
    "scripts-status",
    `Listed ${selectedAssets.length} external scripts and ${data.inlineScripts.length} inline scripts. Review the origins, then choose Allow and scan.`,
    "good",
  );
}

function newScriptReport(tabUrl) {
  return {
    tabUrl, secretRows: [], skipped: [], jwtFlags: [], indicators: [], endpoints: new Map(), operations: new Set(), sourceMaps: [], clientHints: [],
    clientCandidates: [], references: [], loginUrls: new Set(), libraries: new Map(), routes: new Set(), actions: new Map(),
    supabase: { projects: [], keys: [], tables: [] }, keyByRaw: new Map(), seen: new Set(), truncatedFiles: 0, endpointListTruncated: false,
  };
}

function addLibraries(report, libraries, place) {
  for (const lib of libraries) {
    const locations = (mergeLibrary(report.libraries, lib).locations ||= []);
    if (locations.length < 10 && !locations.includes(place)) locations.push(place);
  }
}

// Every check that reads code goes through here: page scripts, and the original files rebuilt from source maps.
function inspectSource(report, source, sourceLabel, sourceUrl, { sourceMapHeader = "", original = false } = {}) {
  const found = findSecretIndicators(source);
  if (found.truncated) report.truncatedFiles += 1;
  for (const indicator of found.matches) {
    const place = `${sourceLabel}:${indicator.line}:${indicator.column}`;
    const label = `${indicator.type} · ${indicator.confidence} confidence · ${indicator.masked} · ${place}`;
    if (report.seen.has(label)) continue; // source maps can be rebuilt more than once
    report.seen.add(label);
    const raw = indicator.raw;
    // The same value in the bundle and in the original file is one finding.
    const key = (raw && report.keyByRaw.get(raw)) || secretKey(indicator, place);
    if (raw) {
      report.keyByRaw.set(raw, key);
      rawValues.set(key, raw);
    }
    if (indicator.type === "JWT-like token" && raw) {
      const decoded = decodeJwt(raw);
      if (decoded) report.jwtFlags.push({ key, source: `${sourceLabel}:${indicator.line}`, flags: decoded.flags });
    }
    report.secretRows.push(raw ? {
      label,
      reveal: () => label.replace(indicator.masked, raw),
      ...(indicator.type === "JWT-like token" ? { decode: () => decodeJwt(raw) } : {}),
    } : label);
    report.indicators.push({ ...indicator, key, source: sourceLabel });
  }

  // Relative fetch()/axios paths resolve against the page that runs the script, not the CDN that hosts it.
  const endpointReport = extractJsEndpoints(source, pageRequestUrl(report.tabUrl).href, 500);
  if (endpointReport.truncated) report.endpointListTruncated = true;
  for (const endpoint of endpointReport.endpoints) {
    const current = report.endpoints.get(endpoint.url);
    if (current) {
      if (!current.sources.includes(sourceLabel)) current.sources.push(sourceLabel);
      if (endpoint.method) current.method ||= endpoint.method;
    } else if (report.endpoints.size < 2000) {
      report.endpoints.set(endpoint.url, { ...endpoint, host: new URL(endpoint.url).origin, sources: [sourceLabel] });
    } else {
      report.endpointListTruncated = true;
    }
  }
  for (const operation of endpointReport.operations) {
    if (report.operations.size < 500) report.operations.add(operation);
    else report.endpointListTruncated = true;
  }
  for (const url of findLoginUrls(source)) report.loginUrls.add(url);
  for (const reference of findReferences(source)) {
    if (!report.references.some((r) => r.type === reference.type && r.value === reference.value && r.source === sourceLabel)) report.references.push({ ...reference, source: sourceLabel });
  }
  mergeSupabase(report.supabase, findSupabase(source));
  if (original) return; // the rest was already read from the bundle

  const sourceMap = findSourceMapReference(source, sourceUrl, sourceMapHeader);
  if (sourceMap && !report.sourceMaps.some((item) => item.url === sourceMap)) report.sourceMaps.push({ url: sourceMap, source: sourceLabel });
  const hints = analyzeClientSideHints(source);
  if (hints.length) report.clientHints.push({ source: sourceLabel, hints });
  for (const candidate of findMessageListenerCandidates(source)) report.clientCandidates.push({ ...candidate, source: sourceLabel });
  addLibraries(report, findLibraries(sourceUrl, source), sourceLabel);
  for (const route of nextRoutes([], [source])) report.routes.add(route);
  for (const action of findServerActions(source)) report.actions.set(action.id, action);
}

// Runs in the page: reads version numbers and the Next.js page list that the page itself keeps in memory.
function readPageGlobals(paths) {
  const read = (path) => { try { return path.split(".").reduce((value, name) => value?.[name], window); } catch { return undefined; } };
  const pages = read("__BUILD_MANIFEST.sortedPages");
  return {
    versions: paths.map((path) => [path, read(path)]).filter(([, value]) => typeof value === "string" && value.length < 40),
    pages: Array.isArray(pages) ? pages.filter((page) => typeof page === "string").slice(0, 3000) : [],
    isNext: Boolean(window.__NEXT_DATA__ || window.__next_f || window.__BUILD_MANIFEST),
  };
}

async function readGlobals(report) {
  try {
    const [answer] = await api.scripting.executeScript({ target: { tabId: activeTab().id }, world: "MAIN", func: readPageGlobals, args: [GLOBAL_PATHS] });
    const { versions, pages, isNext } = answer?.result || {};
    addLibraries(report, librariesFromGlobals(versions), "running on the page");
    for (const route of nextRoutes(pages, [])) report.routes.add(route);
    report.isNext = Boolean(isNext) || report.actions.size > 0;
  } catch { /* the page went away; the script results still count */ }
}

function publishScriptReport(report) {
  collected.pageUrl = sanitizeUrl(report.tabUrl);
  collected.indicators = report.indicators;
  collected.endpoints = {
    endpoints: [...report.endpoints.values()].sort((a, b) => a.host.localeCompare(b.host) || a.url.localeCompare(b.url)),
    operations: [...report.operations].sort(),
    truncated: report.endpointListTruncated,
  };
  collected.sourceMaps = report.sourceMaps;
  collected.jwtFlags = report.jwtFlags;
  collected.clientHints = report.clientHints;
  collected.clientCandidates = report.clientCandidates;
  collected.references = report.references;
  collected.libraries = [...report.libraries.values()];
  collected.nextRoutes = [...report.routes].sort();
  collected.serverActions = [...report.actions.values()];
  const target = supabaseTarget(report.supabase);
  collected.supabase = report.supabase.projects.length ? { projects: report.supabase.projects, tables: report.supabase.tables, publicKeyFound: Boolean(target) } : null;
  collected.loginUrls = [...report.loginUrls];
  reviewLogins();
  probes.refresh();
}

function renderScriptReport(report) {
  const results = byId("scripts-results");
  clear(results);
  addGroup(results, `INDICATORS · ${report.secretRows.length}`, report.secretRows.length ? report.secretRows : ["No configured indicators found in the inspected scripts."]);
  addGroup(results, `OLD LIBRARIES · ${report.libraries.size}`, [...report.libraries.values()].map((lib) => `${lib.name} ${lib.version} · ${lib.vulns.length} known issue(s) · ${lib.vulns.map((v) => v.id).filter(Boolean).join(", ")} · ${lib.locations.join(", ")}`));
  const routes = [...report.routes].sort();
  addGroup(results, `NEXT.JS PAGES · ${routes.length}`, routes.length || !report.isNext ? routes : ["This is a Next.js site, but it does not give away a page list."], routes.join("\n"));
  addGroup(results, `NEXT.JS SERVER ACTIONS · ${report.actions.size}`, [...report.actions.values()].map((a) => `${a.name || "(name hidden)"} · ${a.id}`));
  const groupedEndpoints = new Map();
  const isRoute = (endpoint) => endpoint.kind === "route" || endpoint.kind === "sensitive route";
  for (const endpoint of collected.endpoints.endpoints) {
    const group = isRoute(endpoint) ? `ROUTES IN CODE (UNVERIFIED) · ${endpoint.host}` : `API ENDPOINTS · ${endpoint.host}`;
    groupedEndpoints.set(group, [...(groupedEndpoints.get(group) || []), endpoint]);
  }
  for (const [group, items] of [...groupedEndpoints].sort(([a], [b]) => a.localeCompare(b))) {
    items.sort((a, b) => (a.kind !== "sensitive route") - (b.kind !== "sensitive route"));
    const urls = items.map((endpoint) => endpoint.url);
    const origin = new URL(report.tabUrl).origin;
    addGroup(results, `${group} · ${items.length}${report.endpointListTruncated ? " · capped" : ""}`,
      items.map((endpoint) => `${endpoint.kind === "sensitive route" ? "★ " : ""}${endpoint.method ? `${endpoint.method} ` : ""}${endpoint.url} · ${endpoint.sources.join(", ")}`),
      [
        { label: "curl", text: formatEndpoints(urls, "curl", origin) },
        { label: "ffuf", text: formatEndpoints(urls, "ffuf", origin) },
        { label: "nuclei", text: formatEndpoints(urls, "nuclei", origin) },
      ]);
  }
  const sortedOperations = [...report.operations].sort();
  addGroup(results, `GRAPHQL OPERATIONS · ${report.operations.size}`, sortedOperations,
    [{ label: "Copy", text: sortedOperations.join("\n") }]);
  const corsSelect = byId("cors-url");
  clear(corsSelect);
  const currentPage = document.createElement("option");
  currentPage.value = pageRequestUrl(report.tabUrl).href;
  currentPage.textContent = currentPage.value;
  corsSelect.append(currentPage);
  for (const endpoint of collected.endpoints.endpoints) {
    if (isRoute(endpoint) || !isWebUrl(endpoint.url) || endpoint.url.includes("{id}")) continue;
    const option = document.createElement("option");
    option.value = endpoint.url;
    option.textContent = endpoint.url;
    corsSelect.append(option);
  }
  addGroup(
    results,
    `SOURCE MAP REFERENCES · ${report.sourceMaps.length}`,
    report.sourceMaps.map((item) => `${item.check ? `${item.check} · ` : ""}${item.source} → ${item.url}${item.files ? ` · ${item.files} original file(s)` : ""}`),
  );
  addGroup(
    results,
    "CLIENT-SIDE REVIEW HINTS · COUNTS ONLY",
    report.clientHints.flatMap((item) => item.hints.map((hint) => `${item.source} · ${hint.type}: ${hint.count}`)),
  );
  addGroup(
    results,
    `MESSAGE LISTENER CANDIDATES · ${report.clientCandidates.length} · STATIC HEURISTIC`,
    report.clientCandidates.map((candidate) =>
      `${candidate.source}:${candidate.line}:${candidate.column} · no .origin reference within ${candidate.contextLength} characters · review manually`),
  );
  addGroup(results, `REFERENCES · ${report.references.length} · NOT SECRETS`, report.references.map((item) => `${item.type} · ${item.value} · ${item.source}`));
  addGroup(results, `NOT READ · ${report.skipped.length}`, report.skipped);
}

async function scanListedScripts() {
  const pending = pendingScriptReview;
  if (!pending) throw new Error("List the current page's scripts first.");
  const results = byId("scripts-results");
  const origins = pending.selectedOrigins.map((origin) => `${origin}/*`);
  if (origins.length) {
    if (!await ensure({ origins })) {
      // Keep going with whichever script origins are already allowed (usually the page's own).
      const allowed = [];
      for (const origin of pending.selectedOrigins) {
        if (await api.permissions.contains({ origins: [`${origin}/*`] })) allowed.push(origin);
      }
      if (!allowed.length) throw new Error("Host access was not granted; no scripts were fetched.");
      const keep = new Set(allowed);
      pending.selectedAssets = pending.selectedAssets.filter((url) => keep.has(new URL(url).origin));
      pending.omittedAssets = true;
      pending.blockedOrigins = pending.selectedOrigins.filter((origin) => !keep.has(origin));
    }
  }
  const report = newScriptReport(pending.tabUrl);
  scriptReport = report;

  for (const [index, source] of pending.data.inlineScripts.entries()) {
    const sourceUrl = pageRequestUrl(pending.tabUrl).href;
    inspectSource(report, source, `inline script ${index + 1}`, sourceUrl);
  }

  let completed = 0;
  const queue = [...pending.selectedAssets];
  const worker = async () => {
    for (let sourceUrl = queue.shift(); sourceUrl; sourceUrl = queue.shift()) await inspectAsset(sourceUrl);
  };
  const inspectAsset = async (sourceUrl) => {
    try {
      const { source, sourceMapHeader } = await fetchScript(sourceUrl);
      const sourceLabel = sanitizeUrl(sourceUrl);
      inspectSource(report, source, sourceLabel, sourceUrl, { sourceMapHeader });
      completed += 1;
    } catch (error) {
      const reason = error.message?.startsWith("HTTP ")
        || error.message === "Script exceeds the 5 MB size limit."
        || error.message === "Response is not identified as JavaScript or plain text."
        ? error.message
        : "Request failed or timed out.";
      report.skipped.push(`${sanitizeUrl(sourceUrl)} · ${reason}`);
    }
  };
  await Promise.all(Array.from({ length: SCRIPT_FETCHES }, worker));

  // The address alone often names library and version, so this also covers script sites that were not allowed.
  for (const url of new Set(pending.data.scripts)) addLibraries(report, findLibraries(url), sanitizeUrl(url));
  await readGlobals(report);
  publishScriptReport(report);
  renderScriptReport(report);
  const capNote = pending.data.scriptsTruncated || pending.omittedAssets
    ? ` Only ${pending.selectedAssets.length} eligible external scripts were listed.`
    : "";
  const inlineNote = pending.data.inlineScriptsTruncated ? " Inline script data reached the size limit." : "";
  const fileCapNote = report.truncatedFiles ? ` The 50-match-per-file cap applied to ${report.truncatedFiles} file(s).` : "";
  const blocked = pending.blockedOrigins || [];
  blockedScripts = blocked.length;
  if (blocked.length) addGroup(results, "NOT READ · SITE ACCESS NOT GRANTED", blocked);
  setStatus(
    "scripts-status",
    `Inspected ${completed} external scripts and ${pending.data.inlineScripts.length} inline scripts. Secret values remain masked.${blocked.length ? ` ${blocked.length} script site(s) were not read: choose List scripts, then Allow and scan.` : ""}${capNote}${inlineNote}${fileCapNote}`,
    blocked.length ? "warn" : "good",
  );
  pendingScriptReview = null;
  byId("scripts-scan-button").disabled = true;
  byId("sourcemaps-button").disabled = !report.sourceMaps.length;
}

const MAX_MAP_CHECKS = 25;
const MAX_MAP_BYTES = 25_000_000;
const MAX_ORIGINAL_BYTES = 60_000_000; // all original files together

async function checkSourceMaps() {
  const report = scriptReport;
  const maps = (report?.sourceMaps || []).filter((item) => !item.url.includes("%5BREDACTED%5D")).slice(0, MAX_MAP_CHECKS);
  if (!maps.length) throw new Error("Scan scripts first; no checkable source-map references were found.");
  const origins = [...new Set(maps.map((item) => `${new URL(item.url).origin}/*`))];
  if (!await ensure({ origins })) throw new Error("Host access was not granted; no source maps were requested.");
  originalFiles = [];
  const notes = [];
  let bytes = 0;
  let sincePause = 0;
  for (const item of maps) {
    if (bytes > MAX_ORIGINAL_BYTES) {
      item.check ||= "not checked (60 MB of original code reached)";
      continue;
    }
    item.problem = "";
    try {
      const response = await fetch(pageRequestUrl(item.url).href, {
        method: "GET",
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
        referrerPolicy: "no-referrer",
        signal: AbortSignal.timeout(30_000),
      });
      if (response.status !== 200) {
        await response.body?.cancel().catch(() => {});
        item.check = `not exposed (HTTP ${response.status})`;
        continue;
      }
      const text = await readLimitedResponse(response, MAX_MAP_BYTES);
      if (!isSourceMapBody(200, text)) {
        item.check = "not exposed (the answer is not a source map)";
        continue;
      }
      item.check = "EXPOSED";
      let parsed;
      try {
        parsed = parseSourceMap(text);
      } catch {
        item.problem = "The file is there, but it could not be read as a source map. Download it and look by hand.";
        continue;
      }
      const { files, skipped, missing } = parsed;
      item.files = files.length;
      const mapName = new URL(item.url).pathname.split("/").pop();
      for (const file of files) {
        if (originalFiles.some((known) => known.path === file.path && known.content === file.content)) continue; // same file in several bundles
        bytes += file.content.length;
        if (bytes > MAX_ORIGINAL_BYTES) break;
        originalFiles.push(file);
        sincePause += file.content.length;
        if (sincePause > 1_000_000) { // let the panel breathe
          sincePause = 0;
          await new Promise((resolve) => setTimeout(resolve));
        }
        inspectSource(report, file.content, `${file.path} (${mapName})`, report.tabUrl, { original: true });
      }
      if (skipped || missing) notes.push(`${mapName}: ${skipped} third-party file(s) skipped${missing ? `, ${missing} file(s) have a name but no text` : ""}`);
    } catch (error) {
      if (isSourceMapBody(200, error?.start || "")) {
        item.check = "EXPOSED";
        item.problem = "It is too large to rebuild here (over 25 MB). Download it and search it by hand.";
      } else item.check = error?.start ? "not exposed (a large file, but not a source map)" : "request failed, redirected, or timed out";
    }
  }
  if (bytes > MAX_ORIGINAL_BYTES) notes.push("Stopped at 60 MB of original code.");
  const exposed = maps.filter((item) => item.check === "EXPOSED").length;
  publishScriptReport(report);
  renderScriptReport(report);
  byId("source-search").disabled = !originalFiles.length;
  const results = byId("source-results");
  clear(results);
  addGroup(results, `ORIGINAL FILES · ${originalFiles.length}`, originalFiles.map((file) => sourceRow(file, file.path)));
  addGroup(results, "NOTES", notes);
  setStatus("scripts-status", `Checked ${maps.length} source map(s): ${exposed} exposed, ${originalFiles.length} original file(s) rebuilt and checked.`, exposed ? "warn" : "good");
}

// The whole file is masked before anything is cut out of it, so half a key cannot slip through.
const maskedText = (file) => (file.masked ??= maskSecrets(file.content));

// Opens a file, or closes it again. Secrets are masked here too; use Reveal on the finding.
function sourceRow(file, label, note = "", line = 1) {
  let shown = null;
  return {
    label,
    note,
    open: (item) => {
      if (shown) {
        shown.remove();
        shown = null;
        return;
      }
      const from = Math.max(0, line - 20);
      const lines = maskedText(file).split("\n");
      shown = document.createElement("pre");
      shown.textContent = `${from ? `… from line ${from + 1}\n` : ""}${lines.slice(from, from + 400).join("\n").slice(0, 60_000)}${lines.length > from + 400 ? "\n… cut here" : ""}`;
      item.append(shown);
    },
  };
}

function searchOriginalFiles() {
  const query = byId("source-search").value.trim();
  const results = byId("source-results");
  clear(results);
  if (query.length < 2) {
    addGroup(results, `ORIGINAL FILES · ${originalFiles.length}`, originalFiles.map((file) => sourceRow(file, file.path)));
    return;
  }
  const hits = searchSources(originalFiles, query, maskedText);
  addGroup(results, `FOUND · ${hits.length}${hits.length === 100 ? " (first 100)" : ""}`,
    hits.length ? hits.map((hit) => sourceRow(hit.file, `${hit.file.path}:${hit.line}`, hit.text, hit.line)) : ["Nothing found in the original files."]);
}

const pageOf = (value) => { const url = pageRequestUrl(value); return url.origin + url.pathname; };

// The policy that applies to a page: its header plus <meta> tags. Report-Only policies block nothing, so they are not read.
async function readPolicies(response, tab) {
  const page = pageOf(tab.url);
  const answered = pageOf(response.url || tab.url);
  if (!response.ok || answered !== page) {
    collected.csp = { page, policies: null, why: response.ok ? `without a login this page sends you to ${new URL(answered).pathname}` : `the site answered the check with HTTP ${response.status}` };
    return;
  }
  let metas = [];
  try {
    const [answer] = await api.scripting.executeScript({ target: { tabId: tab.id }, func: () =>
      [...document.querySelectorAll('meta[http-equiv="content-security-policy" i]')].map((m) => m.content).slice(0, 10) });
    if (Array.isArray(answer?.result)) metas = answer.result.filter((m) => typeof m === "string");
  } catch { /* header only */ }
  collected.csp = { page, policies: parsePolicies(response.headers.get("content-security-policy"), metas) };
}

async function fetchPolicies(tab) {
  if (collected.csp?.page === pageOf(tab.url)) return;
  const response = await fetch(pageRequestUrl(tab.url).href, { method: "GET", credentials: "omit", cache: "no-store", redirect: "follow", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(15_000) });
  if (response.body) await response.body.cancel().catch(() => {});
  await readPolicies(response, tab);
}

async function runHeaderCheck() {
  clear(byId("headers-results"));
  collected.headers = null;
  const tab = activeTab();
  const target = pageRequestUrl(tab.url);
  if (!await ensure({ origins: [originPattern(target.href)] })) throw new Error("Host access was not granted; no request was made.");
  // GET (not HEAD): some stacks only send CSP on GET. Redirects are followed and the final URL is reported.
  const response = await fetch(target.href, {
    method: "GET",
    credentials: "omit",
    cache: "no-store",
    redirect: "follow",
    referrerPolicy: "no-referrer",
    signal: AbortSignal.timeout(15_000),
  });
  if (response.body) await response.body.cancel().catch(() => {});
  const finalUrl = response.url || target.href;
  await readPolicies(response, tab);
  const audit = auditSecurityHeaders(new URL(finalUrl).protocol, [...response.headers.entries()]);
  collected.pageUrl = sanitizeUrl(tab.url);
  collected.headers = { responseStatus: response.status, finalUrl: sanitizeUrl(finalUrl), redirected: response.redirected, ...audit };
  const results = byId("headers-results");
  clear(results);
  const icon = { present: "✔", "not applicable": "–", weak: "⚠", missing: "✖" };
  addGroup(results, `HTTP ${response.status}${response.redirected ? ` · redirected to ${sanitizeUrl(finalUrl)}` : ""} · unauthenticated`,
    audit.checks.map((c) => `${icon[c.status] || "•"} ${c.name} · ${c.status}${c.note ? ` · ${c.note}` : ""}`));
  if (audit.disclosures.length) {
    addGroup(results, "VERSION / STACK DISCLOSURE", audit.disclosures.map((d) => `${d.name}: ${d.value}`));
  }
  addGroup(results, `ALL RESPONSE HEADERS · ${audit.all.length}`, audit.all.map(([n, v]) => `${n}: ${v}`),
    [{ label: "Copy", text: audit.all.map(([n, v]) => `${n}: ${v}`).join("\n") }]);
  setStatus("headers-status", "One cookie-free GET (body discarded). Logged-in responses can differ: confirm in Burp.", "good");
}

async function runCookieCheck() {
  clear(byId("cookies-results"));
  collected.cookies = null;
  const tab = activeTab();
  const target = pageRequestUrl(tab.url);
  const granted = await ensure({
    permissions: ["cookies"],
    origins: [originPattern(target.href)],
  });
  if (!granted) throw new Error("Cookie metadata access was not granted; no cookies were read.");

  const cookieMetadata = (await api.cookies.getAll({ url: tab.url })).map(({
    name,
    domain,
    path,
    secure,
    httpOnly,
    sameSite,
    expirationDate,
  }) => ({
    name,
    domain,
    path,
    secure,
    httpOnly,
    sameSite,
    expirationDate,
  }));
  const checks = analyzeCookieFlags(cookieMetadata, target.protocol);
  collected.pageUrl = sanitizeUrl(tab.url);
  collected.cookies = checks;
  const rows = checks.map((cookie) =>
    `${cookie.name} · ${cookie.domain}${cookie.path} · Secure=${cookie.secure} · HttpOnly=${cookie.httpOnly} · SameSite=${cookie.sameSite} · ${cookie.flags.join("; ") || "No configured flag issue"}`);
  addGroup(
    byId("cookies-results"),
    `COOKIE METADATA · ${checks.length} · VALUES OMITTED`,
    rows.length ? rows : ["No cookies matched this page URL."],
  );
  setStatus("cookies-status", "Only cookie metadata was retained; cookie values were discarded.", "good");
}

async function runStorageCheck() {
  clear(byId("storage-results"));
  collected.storage = null;
  const { tab, data } = await extractFromActiveTab(collectWebStorage);
  const items = [];
  const rows = [];
  for (const { area, name, value } of data.entries) {
    const [secret] = findSecretIndicators(value).matches;
    if (secret) {
      const key = secretKey(secret, `${area}: ${name}`);
      rawValues.set(key, secret.raw);
      const decoded = secret.type === "JWT-like token" ? decodeJwt(secret.raw) : null;
      const label = `${area} · ${name} · ${secret.type} · ${secret.masked}${decoded?.flags.length ? ` · ${decoded.flags.join(", ")}` : ""}`;
      rows.push({ label, reveal: () => label.replace(secret.masked, secret.raw), ...(decoded ? { decode: () => decoded } : {}) });
      items.push({ area, name, secret: { ...secret } });
    } else if (value && sensitiveParameter(name.split(/[.:/]/).pop())) {
      rows.push({ label: `${area} · ${name} · ****`, reveal: () => `${area} · ${name} · ${value}` });
      items.push({ area, name });
    }
  }
  collected.pageUrl = sanitizeUrl(tab.url);
  collected.storage = items;
  addGroup(byId("storage-results"), `TOKENS IN WEB STORAGE · ${items.length} OF ${data.entries.length} ENTRIES`, rows.length ? rows : ["No login tokens or keys found."]);
  addGroup(byId("storage-results"), "ALL ENTRY NAMES", data.entries.map((entry) => `${entry.area} · ${entry.name}`));
  setStatus("storage-status", "Read locally. Values stay masked and are never saved or exported.", "good");
}

async function runArchiveLookup() {
  clear(byId("archive-results"));
  collected.archive = null;
  const tab = activeTab();
  if (!await ensure({ origins: ["https://web.archive.org/*"] })) throw new Error("Web archive access was not granted; no lookup was made.");
  const searchUrl = archiveHostSearchUrl(tab.url);
  setStatus("archive-status", `Waiting for archive.org (whole host ${new URL(tab.url).hostname}; can take up to a minute)…`);
  let response;
  try {
    response = await fetch(searchUrl, {
      method: "GET",
      credentials: "omit",
      cache: "no-store",
      redirect: "follow",
      referrerPolicy: "no-referrer",
      signal: AbortSignal.timeout(60_000),
    });
  } catch (error) {
    throw new Error(error?.name === "TimeoutError"
      ? "archive.org did not answer within 60 s (it is often slow). Try again in a minute."
      : "Could not reach archive.org (network error or blocked).");
  }
  if ([429, 503, 502, 504].includes(response.status)) throw new Error(`archive.org is busy or rate-limiting (HTTP ${response.status}). Try again later.`);
  if (!response.ok) throw new Error(`Archive lookup failed with HTTP ${response.status}.`);
  const rows = await response.json();
  const archive = classifyArchiveRows(rows);
  collected.pageUrl = sanitizeUrl(tab.url);
  collected.archive = archive;
  const results = byId("archive-results");
  clear(results);
  const link = (u) => {
    try {
      return { href: archiveSnapshotUrl(u.timestamp, u.url), label: `${u.timestamp.slice(0, 8)} · ${u.url}` };
    } catch {
      return `${u.timestamp.slice(0, 8)} · ${u.url}`;
    }
  };
  const list = (items) => items.map((u) => u.url).join("\n");
  addGroup(results, "SNAPSHOTS BY YEAR", [archive.years.map(([y, n]) => `${y}: ${n}`).join(" · ") || "none"]);
  addGroup(results, `INTERESTING FILES · ${archive.interestingFiles.length}`, archive.interestingFiles.slice(0, 300).map(link),
    [{ label: "Copy", text: list(archive.interestingFiles) }]);
  addGroup(results, `ADMIN / API / DEBUG PATHS · ${archive.sensitivePaths.length}`, archive.sensitivePaths.slice(0, 300).map(link),
    [{ label: "Copy", text: list(archive.sensitivePaths) }]);
  addGroup(results, `URLS WITH PARAMETERS · ${archive.withParameters.length}`, archive.withParameters.slice(0, 300).map(link),
    [{ label: "Copy", text: list(archive.withParameters) }]);
  addGroup(results, `PARAMETER NAMES · ${archive.parameterNames.length}`, archive.parameterNames,
    [{ label: "Copy", text: archive.parameterNames.join("\n") }]);
  addGroup(results, `ALL ARCHIVED URLS · ${archive.total}`, [`${archive.total} unique non-static URLs (copy for httpx / nuclei).`],
    [{ label: "Copy all", text: list(archive.all) }]);
  setStatus("archive-status", archive.total
    ? `archive.org returned ${archive.total} unique URLs for the host (capped at 2,000 rows). Sensitive query values are redacted.`
    : "No archived URLs for this host.", "good");
}

async function runTechnologyCheck() {
  clear(byId("technology-results"));
  collected.technologies = null;
  const { tab, data } = await extractFromActiveTab(collectTechnologySignals);
  const technologies = detectTechnologies(data);
  collected.pageUrl = sanitizeUrl(tab.url);
  collected.technologies = technologies;
  const rows = technologies.map((technology) =>
    `${technology.name} · ${technology.version} · ${technology.confidence} confidence · ${technology.evidence.join(", ")}`);
  addGroup(
    byId("technology-results"),
    `TECHNOLOGY CLUES · ${technologies.length}`,
    rows.length ? rows : ["No configured technology markers found."],
  );
  setStatus(
    "technology-status",
    "Detected from the current page's DOM and script URLs only; versions are shown only when exposed.",
    "good",
  );
}

async function runAnnotationReview() {
  clear(byId("annotations-results"));
  collected.annotations = null;
  const { tab, data } = await extractFromActiveTab(collectPageAnnotations);
  collected.pageUrl = sanitizeUrl(tab.url);
  const commentRows = [];
  const realComments = data.comments.filter((comment) => !isNoiseComment(comment.text));
  const noise = data.comments.length - realComments.length;
  const safeComments = realComments.map((comment) => {
    const tags = classifyComment(comment.text);
    const secret = tags.includes("credential-like")
      ? findSecretIndicators(comment.text).matches[0]
      : null;
    const safeText = secret ? comment.text.replace(secret.raw, secret.masked) : comment.text;
    const label = `[${tags.join(", ") || "comment"}] ${safeText}${comment.truncated ? " … (truncated)" : ""}`;
    if (secret?.raw) {
      rawValues.set(secretKey(secret, "HTML comment"), secret.raw);
      commentRows.push({ label, reveal: () => label.replace(secret.masked, secret.raw) });
    } else {
      commentRows.push(label);
    }
    return { text: safeText, truncated: comment.truncated, tags, ...(secret ? { secret: { ...secret } } : {}) };
  });
  collected.annotations = { ...data, comments: safeComments };
  addGroup(byId("annotations-results"), `COMMENTS · ${realComments.length}${noise ? ` · ${noise} framework markers hidden` : ""}${data.commentsTruncated ? " · capped" : ""}`,
    commentRows, [{ label: "Copy", text: safeComments.map((comment) => comment.text).join("\n") }]);
  addGroup(byId("annotations-results"), "COMMENT COUNTS", [
    `HTML comments: ${data.commentCount}${data.commentsTruncated ? " or more (limit reached)" : ""} (incl. ${noise} empty/SSR markers)`,
    `TODO markers: ${data.todoCount}`,
    `FIXME markers: ${data.fixmeCount}`,
    `URL-like references in comments: ${data.urlMentionCount}`,
  ]);
  addGroup(byId("annotations-results"), "META NAMES · VALUES NOT EXPOSED", data.metaNames);
  setStatus("annotations-status", "Comment text is capped and credential-like values are masked; meta values remain in the page.", "good");
}

async function runReflectionCheck() {
  clear(byId("reflections-results"));
  collected.reflections = null;
  const { tab, data } = await extractFromActiveTab(collectPageReflections);
  const rankOrder = { high: 0, medium: 1, low: 2 };
  const rows = (Array.isArray(data.hits) ? data.hits : [])
    .map((hit) => ({ ...hit, rank: rankReflection(hit) }))
    .sort((a, b) => rankOrder[a.rank] - rankOrder[b.rank] || a.param.localeCompare(b.param));
  collected.pageUrl = sanitizeUrl(tab.url);
  collected.reflectionsPage = pageOf(tab.url);
  collected.reflections = rows.map(({ param, context, tag, attr, encoded, rank }) => ({
    param, context, tag, attr, encoded, rank,
  }));
  addGroup(byId("reflections-results"), `REFLECTION HITS · ${rows.length}`,
    rows.map((hit) => `${hit.rank.toUpperCase()} · ${hit.param} · ${hit.context}${hit.tag ? ` · <${hit.tag}>` : ""}${hit.attr ? ` · ${hit.attr}` : ""}${hit.encoded ? " · encoded" : " · raw"}`));
  setStatus("reflections-status", "Reflection ≠ XSS. The DOM is already decoded, so 'raw' vs 'encoded' is a hint only: confirm with a marker like x\"'<y in Burp. No network requests were made.", rows.length ? "warn" : "good");
}

async function runCorsProbe() {
  clear(byId("cors-results"));
  const selected = byId("cors-url").value;
  const target = pageRequestUrl(selected || activeTab().url);
  const origin = target.origin;
  if (!await ensure({ origins: [`${origin}/*`] })) throw new Error("Host access was not granted; no CORS requests were made.");
  const requestOrigin = api.runtime.getURL("").replace(/\/$/, ""); // URL().origin is "null" for extension schemes outside Chrome
  // Verified in Chrome 2026-12: extension GET/HEAD carry no Origin header, OPTIONS does. OPTIONS is the
  // read-only preflight method, so it is the probe; the cache-busted GET shows the plain response for contrast.
  const cacheBuster = new URL(target.href);
  cacheBuster.searchParams.set("cb", crypto.randomUUID());
  const probes = [["OPTIONS", target.href], ["GET", cacheBuster.href]];
  const rows = [];
  const corsResults = [];
  for (const [method, url] of probes) {
    try {
      const response = await fetch(url, {
        method,
        credentials: "omit",
        cache: "no-store",
        redirect: "manual",
        referrerPolicy: "no-referrer",
        signal: AbortSignal.timeout(10_000),
      });
      const acao = response.headers.get("access-control-allow-origin");
      const verdict = method === "GET" && !acao
        ? "no ACAO on plain GET (Chrome sends no Origin on extension GETs)"
        : classifyCors(acao, response.headers.get("access-control-allow-credentials"), requestOrigin);
      rows.push(`${method} · ${verdict} · HTTP ${response.status} · ${sanitizeUrl(url)}`);
      corsResults.push({ method, verdict, url: sanitizeUrl(url), status: response.status });
      if (response.body) await response.body.cancel();
    } catch (error) {
      rows.push(`${method} · inconclusive (request failed: ${error?.name || "error"}${error?.message ? ` ${String(error.message).slice(0, 80)}` : ""}) · ${sanitizeUrl(url)}`);
    }
  }
  collected.cors = rows;
  collected.corsResults = corsResults;
  addGroup(byId("cors-results"), "CORS · OPTIONS (sends this extension's Origin) + plain GET · no cookies", rows,
    [{ label: "Copy curl", text: `curl -sI -H 'Origin: https://evil.example' '${target.href.replaceAll("'", "'\\''")}'` }]);
  addGroup(byId("cors-results"), "MANUAL CONFIRMATION", [
    "Confirm in Burp with Origin: https://evil.example and Origin: null.",
    `Request origin expected from this extension: ${requestOrigin}`,
  ]);
  setStatus("cors-status", "Sent one OPTIONS (carries Origin) and one cache-busted GET, without cookies. Confirm with an attacker origin in Burp.", "warn");
}

function noteKeyFor(url) {
  const parsed = pageRequestUrl(url);
  return `page-inspector-note:${parsed.origin}`;
}

async function loadNote() {
  const tab = activeTab();
  const key = noteKeyFor(tab.url);
  const stored = await api.storage.local.get(key);
  const note = stored[key];
  if (!note) {
    byId("note-text").value = "";
    byId("note-tags").value = "";
    byId("note-confidence").value = "medium";
    collected.note = null;
    setStatus("notes-status", "No saved note for this site.", "");
    return;
  }
  byId("note-text").value = note.text || "";
  byId("note-tags").value = (note.tags || []).join(", ");
  byId("note-confidence").value = note.confidence || "medium";
  collected.pageUrl = sanitizeUrl(tab.url);
  collected.note = { site: new URL(tab.url).origin, ...note };
  setStatus("notes-status", `Loaded local note · updated ${note.updatedAt}.`, "good");
}

async function saveNote() {
  const tab = activeTab();
  const text = byId("note-text").value.trim();
  if (!text) throw new Error("Enter a note before saving.");
  const confidence = byId("note-confidence").value;
  if (!["low", "medium", "high"].includes(confidence)) {
    throw new Error("Choose a valid confidence level.");
  }
  const tags = [...new Set(byId("note-tags").value.split(",").map((tag) => tag.trim()).filter(Boolean))]
    .slice(0, 20)
    .map((tag) => tag.slice(0, 40));
  const note = { text, tags, confidence, updatedAt: new Date().toISOString() };
  await api.storage.local.set({ [noteKeyFor(tab.url)]: note });
  collected.pageUrl = sanitizeUrl(tab.url);
  collected.note = { site: new URL(tab.url).origin, ...note };
  setStatus("notes-status", "Saved locally in this browser profile. Notes are not synced or uploaded.", "good");
}

async function deleteNote() {
  const tab = activeTab();
  await api.storage.local.remove(noteKeyFor(tab.url));
  byId("note-text").value = "";
  byId("note-tags").value = "";
  byId("note-confidence").value = "medium";
  collected.note = null;
  setStatus("notes-status", "Deleted the saved note for this site.", "good");
}

// Exports leave out what you marked "not useful".
function exportFindings() {
  return buildFindings(collected).filter((f) => !hiddenFindings.has(f.id)).map(({ id, rawKey, ...finding }) => finding);
}

function exportPayload() {
  const results = {};
  for (const section of ["inventory", "headers", "cookies", "indicators", "endpoints", "libraries", "nextRoutes", "serverActions", "supabase", "supabaseResults", "survival", "sourceMaps", "clientHints", "clientCandidates", "access", "dom", "logins", "redirects", "references", "storage", "jwtFlags", "reflections", "corsResults", "archive", "technologies", "annotations"]) {
    if (collected[section] !== null) results[section] = collected[section];
  }
  if (byId("include-notes").checked && collected.note) results.note = collected.note;
  if (Object.keys(results).length) results.findings = exportFindings();
  if (!Object.keys(results).length) {
    throw new Error("Run an inspection action before exporting.");
  }
  return sanitizeExportData({
    schema: "recon-lens/export/v1",
    exportedAt: new Date().toISOString(),
    pageUrl: collected.pageUrl,
    results,
  });
}

function csvEscape(value) {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  return `"${String(text ?? "").replaceAll('"', '""')}"`;
}

function downloadBlob(blob, filename) {
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 30_000);
}

function downloadExport(format) {
  const payload = exportPayload();
  const body = format === "json"
    ? JSON.stringify(payload, null, 2)
    : [
      ["section", "field", "value"],
      ...Object.entries(payload.results).flatMap(([section, data]) =>
        Object.entries(data).map(([field, value]) => [section, field, value])),
    ].map((row) => row.map(csvEscape).join(",")).join("\r\n");
  const blob = new Blob([format === "csv" ? `\uFEFF${body}` : body], {
    type: format === "json" ? "application/json" : "text/csv;charset=utf-8",
  });
  downloadBlob(blob, `recon-lens-${new Date().toISOString().slice(0, 10)}.${format}`);
  const note = byId("include-notes").checked && payload.results.note ? " The saved note was included." : "";
  setStatus("export-status", `Prepared sanitized ${format.toUpperCase()} export.${note}`, "good");
}

function downloadFindingsExport() {
  const payload = sanitizeExportData({
    schema: "recon-lens/findings/v1",
    exportedAt: new Date().toISOString(),
    pageUrl: collected.pageUrl,
    findings: exportFindings(),
  });
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  downloadBlob(blob, `recon-lens-findings-${new Date().toISOString().slice(0, 10)}.json`);
  setStatus("findings-export-status", `Prepared sanitized findings JSON with ${payload.findings.length} candidate(s).`, "good");
}

async function bindAction(buttonId, statusId, action) {
  const button = byId(buttonId);
  button.addEventListener("click", async () => {
    button.disabled = true;
    running += 1;
    setStatus(statusId, "Working…");
    try {
      await action();
    } catch (error) {
      setStatus(statusId, error?.message || "The action failed.", "warn");
    } finally {
      button.disabled = false;
      running -= 1;
      renderFindings();
      if (!running && missedRefresh) {
        missedRefresh = false;
        await refreshTab();
      }
    }
  });
}

await bindAction("scan-button", "scan-status", runScan);
await bindAction("inventory-button", "inventory-status", runInventory);
await bindAction("headers-button", "headers-status", runHeaderCheck);
await bindAction("cookies-button", "cookies-status", runCookieCheck);
await bindAction("scripts-list-button", "scripts-status", listScripts);
await bindAction("scripts-scan-button", "scripts-status", scanListedScripts);
await bindAction("sourcemaps-button", "scripts-status", checkSourceMaps);
await bindAction("forget-button", "forget-status", forgetSite);
await bindAction("login-button", "login-status", runLoginCheck);
setupTests({ api, byId, bindAction, activeTab, collected, setStatus, addGroup, clear, fetchPolicies, pageOf });
probes = setupProbes({ api, byId, bindAction, activeTab, collected, setStatus, addGroup, clear, readLimitedResponse, fetchPolicies, pageOf, getSupabase: () => supabaseTarget(scriptReport?.supabase) });
await bindAction("storage-button", "storage-status", runStorageCheck);
await bindAction("archive-button", "archive-status", runArchiveLookup);
await bindAction("technology-button", "technology-status", runTechnologyCheck);
await bindAction("annotations-button", "annotations-status", runAnnotationReview);
await bindAction("reflections-button", "reflections-status", runReflectionCheck);
await bindAction("cors-button", "cors-status", runCorsProbe);
await bindAction("load-note-button", "notes-status", loadNote);
await bindAction("save-note-button", "notes-status", saveNote);
await bindAction("delete-note-button", "notes-status", deleteNote);
await bindAction("export-json-button", "export-status", () => downloadExport("json"));
await bindAction("export-csv-button", "export-status", () => downloadExport("csv"));
await bindAction("export-findings-button", "findings-export-status", downloadFindingsExport);
// ---------------------------------------------------------------- findings, scan, tabs, tracking
function make(tag, className = "", text = "") {
  const node = document.createElement(tag);
  node.className = className;
  if (text) node.textContent = text;
  return node;
}

function findingCard(f) {
  const isHidden = hiddenFindings.has(f.id);
  const card = make("details", `finding ${f.severity}${isHidden ? " is-hidden" : ""}`);
  card.open = toggledCards.get(f.id) ?? f.severity === "high";
  const head = make("summary", "finding-head");
  head.append(make("span", "finding-sev", f.severity), make("span", "finding-title", f.title));
  if (collected.news?.findings.includes(f.id)) head.append(make("span", "finding-new", "NEW"));
  head.append(make("span", "finding-area", f.area));
  const hint = f.evidence || f.locations[0];
  if (hint) head.append(make("span", "finding-peek", hint));
  head.addEventListener("click", () => toggledCards.set(f.id, !card.open));
  const body = make("div", "finding-body");
  const evidence = make("div", "finding-evidence", f.evidence);
  if (f.evidence) body.append(evidence);
  if (f.locations.length) {
    body.append(make("div", "finding-evidence finding-places", f.locations.slice(0, 5).join("\n") + (f.locations.length > 5 ? `\n+ ${f.locations.length - 5} more` : "")));
  }
  if (f.confirm) body.append(make("div", "finding-confirm", f.confirm));
  const actions = make("div", "finding-actions");
  if (f.rawKey && rawValues.has(f.rawKey)) {
    const reveal = smallButton("Reveal", () => {
      evidence.textContent = rawValues.get(f.rawKey);
      reveal.remove();
    });
    actions.append(reveal);
  }
  const copy = smallButton("Copy", async () => {
    try {
      await navigator.clipboard.writeText(findingText(f));
      copy.textContent = "Copied";
    } catch {
      copy.textContent = "Copy failed";
    }
  });
  actions.append(copy, smallButton(isHidden ? "Put back" : "Not useful", () => toggleHidden(f)));
  body.append(actions);
  card.append(head, body);
  return card;
}

let infoOpen = false;
function renderFindings() {
  const container = byId("findings");
  const found = buildFindings(collected);
  const all = found.filter((f) => !hiddenFindings.has(f.id));
  byId("hidden-count").textContent = `Show ${found.length - all.length} not useful`;
  byId("hidden-row").hidden = found.length === all.length && !byId("show-hidden").checked;
  const scanned = Object.values(collected).some((v) => v !== null && v !== "");
  byId("findings-tools").hidden = !found.length;
  byId("severity-counts").replaceChildren(...["high", "medium", "low", "info"].map((sev) => {
    const count = all.filter((f) => f.severity === sev).length;
    const tile = make("button", `sev-tile sev-${sev}`);
    tile.type = "button";
    tile.setAttribute("aria-pressed", String(severityFilter === sev));
    tile.append(make("b", "", String(count)), make("span", "", sev));
    tile.addEventListener("click", () => {
      severityFilter = severityFilter === sev ? "" : sev;
      renderFindings();
      byId("severity-counts").children[["high", "medium", "low", "info"].indexOf(sev)].focus(); // the tiles were rebuilt
    });
    return tile;
  }));
  byId("severity-counts").hidden = !scanned;
  const query = byId("findings-search").value.trim().toLowerCase();
  const visible = (byId("show-hidden").checked ? found : all)
    .filter((f) => (!severityFilter || f.severity === severityFilter) && (!query || findingText(f).toLowerCase().includes(query)));
  if (!visible.length) {
    container.replaceChildren(make("p", "empty", !scanned ? "Open a page you are allowed to test, then press Scan page."
      : found.length ? "Nothing matches. Clear the search or the severity filter to see the rest." : "No findings from the checks run so far."));
    return;
  }
  // Info notes are folded away unless you ask for them.
  const folded = severityFilter || query ? [] : visible.filter((f) => f.severity === "info");
  const cards = visible.filter((f) => !folded.includes(f)).map(findingCard);
  if (folded.length) {
    const group = make("details", "info-group");
    group.open = infoOpen;
    const summary = make("summary", "", `${folded.length} info notes`);
    summary.addEventListener("click", () => { infoOpen = !group.open; });
    const list = make("div", "findings");
    list.append(...folded.map(findingCard));
    group.append(summary, list);
    cards.push(group);
  }
  container.replaceChildren(...cards);
}

function findingText(f) {
  return [`[${f.severity.toUpperCase()}] ${f.area}: ${f.title}`, f.evidence, ...f.locations, f.confirm && `→ ${f.confirm}`]
    .filter(Boolean).join("\n    ");
}

function findingsText() {
  return buildFindings(collected).filter((f) => !hiddenFindings.has(f.id)).map(findingText).join("\n");
}

async function runScan() {
  const tab = activeTab();
  // Everything the scan needs, asked once while the click's user gesture is still valid.
  const granted = await api.permissions.request({ origins: [originPattern(tab.url)], permissions: ["cookies"] })
    .catch(() => false);
  if (!granted && !await api.permissions.contains({ origins: [originPattern(tab.url)] })) {
    throw new Error("Site access was not granted; nothing was scanned.");
  }
  scanning = true;
  const steps = [
    ["Inventory", runInventory], ["Headers", runHeaderCheck], ["Cookies", runCookieCheck], ["Browser storage", runStorageCheck],
    ["Technology", runTechnologyCheck], ["Comments", runAnnotationReview], ["Reflections", runReflectionCheck],
    ["Scripts", listScripts], ["Script scan", scanListedScripts],
  ];
  const failed = [];
  const progress = byId("scan-progress");
  try {
    progress.hidden = false;
    progress.max = steps.length + 1;
    for (const [done, [label, step]] of steps.entries()) {
      progress.value = done + 0.3;
      setStatus("scan-status", `Scanning · ${label}…`);
      try {
        await step();
      } catch (error) {
        failed.push(`${label}: ${error?.message || "failed"}`);
      }
      renderFindings();
    }
    if (collected.sourceMaps?.length) {
      progress.value = steps.length;
      setStatus("scan-status", "Scanning · Source maps…");
      try {
        await checkSourceMaps();
      } catch (error) {
        failed.push(`Source maps: ${error?.message || "failed"}`);
      }
    }
  } finally {
    scanning = false;
    progress.hidden = true;
    renderFindings();
  }
  onPageChanged();
  await compareWithHistory();
  renderFindings();
  if (blockedScripts) failed.push(`${blockedScripts} script site(s) need your permission (Code tab)`);
  const total = buildFindings(collected).filter((f) => !hiddenFindings.has(f.id)).length;
  setStatus("scan-status", `Scan finished · ${total} finding(s).${failed.length ? ` Skipped: ${failed.join(" | ")}` : ""} Archive and the active tests run from their tabs.`,
    failed.length ? "warn" : "good");
}

const tabButtons = [...document.querySelectorAll(".tabs button[data-tab]")];
function activateTab(tabButton) {
  for (const other of tabButtons) {
    const selected = other === tabButton;
    other.setAttribute("aria-selected", String(selected));
    other.setAttribute("tabindex", selected ? "0" : "-1");
  }
  for (const panel of document.querySelectorAll(".tab-panel")) {
    panel.hidden = panel.dataset.panel !== tabButton.dataset.tab;
  }
}

for (const tabButton of tabButtons) {
  tabButton.addEventListener("click", () => activateTab(tabButton));
  tabButton.addEventListener("keydown", (event) => {
    const selectedIndex = tabButtons.indexOf(tabButton);
    let nextIndex;
    if (event.key === "ArrowRight") nextIndex = (selectedIndex + 1) % tabButtons.length;
    else if (event.key === "ArrowLeft") nextIndex = (selectedIndex - 1 + tabButtons.length) % tabButtons.length;
    else if (event.key === "Home") nextIndex = 0;
    else if (event.key === "End") nextIndex = tabButtons.length - 1;
    else return;
    event.preventDefault();
    const next = tabButtons[nextIndex];
    activateTab(next);
    next.focus();
  });
}

byId("version").textContent = `v${api.runtime.getManifest?.().version || ""}`;
byId("findings-search").addEventListener("input", renderFindings);
byId("source-search").addEventListener("change", searchOriginalFiles);
byId("show-hidden").addEventListener("change", renderFindings);
byId("copy-findings-button").addEventListener("click", async () => {
  const button = byId("copy-findings-button");
  try {
    await navigator.clipboard.writeText(findingsText() || "No findings.");
    button.textContent = "Copied";
  } catch {
    button.textContent = "Copy failed";
  }
});
byId("tabs-access-button").addEventListener("click", async () => {
  if (await api.permissions.request({ permissions: ["tabs"] }).catch(() => false)) await refreshTab();
});
api.tabs.onActivated?.addListener(({ tabId }) => { if (!pinnedTabId) void refreshTab(tabId); });
api.tabs.onUpdated?.addListener((tabId, changeInfo) => {
  if ((pinnedTabId || cachedTab?.id) === tabId && (changeInfo.url || changeInfo.status === "complete")) void refreshTab(tabId);
});
// Up to v0.2.0 the extension could store a Kali HQ address and token. That link is gone, so wipe them. Notes are kept.
await api.storage.local.remove(["pageInspectorHQUrl", "pageInspectorHQTarget", "pageInspectorHQToken", "autoScopeBadge"]);
await refreshTab();
renderFindings();
