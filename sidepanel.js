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
  findSecretIndicators,
  findSourceMapReference,
  analyzeClientSideHints,
  isS3Reference,
  isSourceMapBody,
  pageRequestUrl,
  rankReflection,
  sanitizeUrl,
  sensitiveParameter,
} from "./analyze.js";
import { hqRequest } from "./hq.js";

const api = globalThis.browser || globalThis.chrome;
const MAX_SCRIPTS = 25;
const MAX_SCRIPT_ORIGINS = 12;
const MAX_SCRIPT_BYTES = 1_000_000;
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
  annotations: null,
  note: null,
};
let cachedTab = null;
let cachedTabError = null;
let scanning = false;
const pinnedTabId = Number(new URLSearchParams(location.search).get("tab")) || null;
let pendingScriptReview = null;
let hqConnection = null;

function isWebUrl(value) {
  return /^https?:\/\//i.test(value || "");
}

// The side panel stays open across navigation and tab switches, so the target is tracked, not cached once.
async function refreshTab(tabId = null) {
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
    const changed = (tab?.url || "") !== (cachedTab?.url || "") || tab?.id !== cachedTab?.id;
    cachedTab = tab || null;
    cachedTabError = null;
    if (changed) onTargetChanged();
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

function onTargetChanged() {
  for (const key of Object.keys(collected)) if (key !== "note") collected[key] = null;
  pendingScriptReview = null;
  for (const node of document.querySelectorAll(".results")) node.replaceChildren();
  for (const node of document.querySelectorAll(".status")) node.textContent = "";
  for (const id of ["scripts-scan-button", "sourcemaps-button"]) if (byId(id)) byId(id).disabled = true;
  resetCorsOptions();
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
  const group = document.createElement("section");
  group.className = "result-group";
  const heading = document.createElement("h3");
  heading.className = "result-title";
  heading.textContent = title;
  for (const { label, text } of (Array.isArray(copyButtons) ? copyButtons : copyButtons ? [{ label: "Copy", text: copyButtons }] : [])) {
    const copy = smallButton(label, async () => {
      try {
        await navigator.clipboard.writeText(text);
        copy.textContent = `${label} copied`;
      } catch {
        copy.textContent = "Copy failed";
      }
    });
    heading.append(" ", copy);
  }
  const list = document.createElement("ul");
  list.className = "result-list";

  for (const row of rows) {
    const item = document.createElement("li");
    if (typeof row === "string") {
      item.textContent = row;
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
  group.append(heading, list);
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
  const maxScripts = 25;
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
  const scripts = [...document.scripts]
    .filter((script) => script.src)
    .map((script) => normalize(script.src))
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
  const maxScripts = 25;
  const normalize = (value) => {
    try {
      const url = new URL(value, location.href);
      return ["http:", "https:"].includes(url.protocol) ? url.href : "";
    } catch {
      return "";
    }
  };
  const scripts = [...document.scripts]
    .filter((script) => script.src)
    .map((script) => normalize(script.src))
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

async function extractFromActiveTab(func) {
  const tab = activeTab();
  if (!await ensure({ origins: [originPattern(tab.url)] })) throw new Error("Site access was not granted; nothing was read.");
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

async function runInventory() {
  clear(byId("inventory-results"));
  collected.inventory = null;
  const { data } = await extractFromActiveTab(collectPageInventory);
  renderInventory(data);
  setStatus("inventory-status", "Page inventory extracted locally. Sensitive query values are redacted.", "good");
}

async function readLimitedResponse(response) {
  const length = Number(response.headers.get("content-length"));
  if (Number.isFinite(length) && length > MAX_SCRIPT_BYTES) {
    throw new Error("Script exceeds the 1 MB size limit.");
  }
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_SCRIPT_BYTES) {
        await reader.cancel();
        throw new Error("Script exceeds the 1 MB size limit.");
      }
      chunks.push(value);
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
    `Listed ${selectedAssets.length} external scripts and ${data.inlineScripts.length} inline scripts. Review the origins, then choose Grant access + scan.`,
    "good",
  );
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
    }
  }
  const findings = [];
  const secretRows = [];
  const jwtFlags = [];
  const indicators = [];
  const endpoints = new Map();
  const operations = new Set();
  const sourceMaps = [];
  const clientHints = [];
  let truncatedFiles = 0;
  let endpointListTruncated = false;

  const inspectSource = (source, sourceLabel, sourceUrl, sourceMapHeader = "") => {
    const report = findSecretIndicators(source);
    if (report.truncated) truncatedFiles += 1;
    for (const indicator of report.matches) {
      const label = `${indicator.type} · ${indicator.confidence} confidence · ${indicator.masked} · ${sourceLabel}:${indicator.line}:${indicator.column}`;
      const raw = indicator.raw;
      if (indicator.type === "JWT-like token" && raw) {
        const decoded = decodeJwt(raw);
        if (decoded) jwtFlags.push({ source: `${sourceLabel}:${indicator.line}`, flags: decoded.flags });
      }
      findings.push(label);
      secretRows.push(raw ? {
        label,
        reveal: () => label.replace(indicator.masked, raw),
        ...(indicator.type === "JWT-like token" ? { decode: () => decodeJwt(raw) } : {}),
      } : label);
      indicators.push({ ...indicator, source: sourceLabel });
    }

    // Relative fetch()/axios paths resolve against the page that runs the script, not the CDN that hosts it.
    const endpointReport = extractJsEndpoints(source, pageRequestUrl(pending.tabUrl).href, 100);
    if (endpointReport.truncated) endpointListTruncated = true;
    for (const endpoint of endpointReport.endpoints) {
      const current = endpoints.get(endpoint.url);
      if (current) {
        if (!current.sources.includes(sourceLabel)) current.sources.push(sourceLabel);
      } else if (endpoints.size < 500) {
        endpoints.set(endpoint.url, {
          ...endpoint,
          host: new URL(endpoint.url).origin,
          sources: [sourceLabel],
        });
      } else {
        endpointListTruncated = true;
      }
    }
    for (const operation of endpointReport.operations) {
      if (operations.size < 500) operations.add(operation);
      else endpointListTruncated = true;
    }

    const sourceMap = findSourceMapReference(source, sourceUrl, sourceMapHeader);
    if (sourceMap && !sourceMaps.some((item) => item.url === sourceMap)) {
      sourceMaps.push({ url: sourceMap, source: sourceLabel });
    }
    const hints = analyzeClientSideHints(source);
    if (hints.length) clientHints.push({ source: sourceLabel, hints });
  };

  for (const [index, source] of pending.data.inlineScripts.entries()) {
    const sourceUrl = pageRequestUrl(pending.tabUrl).href;
    inspectSource(source, `inline script ${index + 1}`, sourceUrl);
  }

  let completed = 0;
  for (const sourceUrl of pending.selectedAssets) {
    try {
      const { source, sourceMapHeader } = await fetchScript(sourceUrl);
      const sourceLabel = sanitizeUrl(sourceUrl);
      inspectSource(source, sourceLabel, sourceUrl, sourceMapHeader);
      completed += 1;
    } catch (error) {
      const reason = error.message?.startsWith("HTTP ")
        || error.message === "Script exceeds the 1 MB size limit."
        || error.message === "Response is not identified as JavaScript or plain text."
        ? error.message
        : "Request failed or timed out.";
      findings.push(`Skipped · ${sanitizeUrl(sourceUrl)} · ${reason}`);
      secretRows.push(`Skipped · ${sanitizeUrl(sourceUrl)} · ${reason}`);
    }
  }

  collected.pageUrl = sanitizeUrl(pending.tabUrl);
  collected.indicators = indicators;
  collected.endpoints = {
    endpoints: [...endpoints.values()].sort((a, b) => a.host.localeCompare(b.host) || a.url.localeCompare(b.url)),
    operations: [...operations].sort(),
    truncated: endpointListTruncated,
  };
  collected.sourceMaps = sourceMaps;
  collected.jwtFlags = jwtFlags;
  collected.clientHints = clientHints;
  addGroup(results, `INDICATORS · ${findings.filter((item) => !item.startsWith("Skipped")).length}`, secretRows);
  if (!findings.length) addGroup(results, "RESULT", ["No configured indicators found in the inspected scripts."]);
  const capNote = pending.data.scriptsTruncated || pending.omittedAssets
    ? ` Only ${pending.selectedAssets.length} eligible external scripts were listed.`
    : "";
  const inlineNote = pending.data.inlineScriptsTruncated ? " Inline script data reached the size limit." : "";
  const fileCapNote = truncatedFiles ? ` The 50-match-per-file cap applied to ${truncatedFiles} file(s).` : "";
  const groupedEndpoints = new Map();
  for (const endpoint of collected.endpoints.endpoints) {
    groupedEndpoints.set(endpoint.host, [...(groupedEndpoints.get(endpoint.host) || []), endpoint]);
  }
  for (const [host, items] of groupedEndpoints) {
    const urls = items.map((endpoint) => endpoint.url);
    const origin = new URL(pending.tabUrl).origin;
    addGroup(results, `API-LIKE ENDPOINTS · ${host} · ${items.length}${endpointListTruncated ? " · capped" : ""}`,
      items.map((endpoint) => `${endpoint.url} · ${endpoint.sources.join(", ")}`),
      [
        { label: "curl", text: formatEndpoints(urls, "curl", origin) },
        { label: "ffuf", text: formatEndpoints(urls, "ffuf", origin) },
        { label: "nuclei", text: formatEndpoints(urls, "nuclei", origin) },
      ]);
  }
  const sortedOperations = [...operations].sort();
  addGroup(results, `GRAPHQL OPERATIONS · ${operations.size}`, sortedOperations,
    [{ label: "Copy", text: sortedOperations.join("\n") }]);
  const corsSelect = byId("cors-url");
  clear(corsSelect);
  const currentPage = document.createElement("option");
  currentPage.value = pageRequestUrl(pending.tabUrl).href;
  currentPage.textContent = currentPage.value;
  corsSelect.append(currentPage);
  for (const endpoint of collected.endpoints.endpoints) {
    const option = document.createElement("option");
    option.value = endpoint.url;
    option.textContent = endpoint.url;
    corsSelect.append(option);
  }
  addGroup(
    results,
    `SOURCE MAP REFERENCES · ${sourceMaps.length} · NOT FETCHED`,
    sourceMaps.map((item) => `${item.source} → ${item.url}`),
  );
  addGroup(
    results,
    "CLIENT-SIDE REVIEW HINTS · COUNTS ONLY",
    clientHints.flatMap((item) => item.hints.map((hint) => `${item.source} · ${hint.type}: ${hint.count}`)),
  );
  setStatus(
    "scripts-status",
    `Inspected ${completed} external scripts and ${pending.data.inlineScripts.length} inline scripts. Secret values remain masked; source maps were not fetched.${capNote}${inlineNote}${fileCapNote}`,
    "good",
  );
  pendingScriptReview = null;
  byId("scripts-scan-button").disabled = true;
  byId("sourcemaps-button").disabled = !sourceMaps.length;
}

const MAX_MAP_CHECKS = 25;

async function readPrefix(response, maxBytes) {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes.slice(0, maxBytes));
}

async function checkSourceMaps() {
  const maps = (collected.sourceMaps || []).filter((item) => !item.url.includes("%5BREDACTED%5D")).slice(0, MAX_MAP_CHECKS);
  if (!maps.length) throw new Error("Scan scripts first; no checkable source-map references were found.");
  const origins = [...new Set(maps.map((item) => `${new URL(item.url).origin}/*`))];
  if (!await ensure({ origins })) throw new Error("Host access was not granted; no source maps were requested.");
  const rows = [];
  for (const item of maps) {
    let verdict;
    try {
      const response = await fetch(pageRequestUrl(item.url).href, {
        method: "GET",
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
        referrerPolicy: "no-referrer",
        signal: AbortSignal.timeout(10_000),
      });
      const prefix = await readPrefix(response, 2048);
      verdict = isSourceMapBody(response.status, prefix) ? "EXPOSED" : `not exposed (HTTP ${response.status})`;
    } catch {
      verdict = "request failed, redirected, or timed out";
    }
    item.check = verdict;
    rows.push({ href: item.url, label: `${verdict} · ${item.url} · from ${item.source}` });
  }
  const exposed = maps.filter((item) => item.check === "EXPOSED");
  addGroup(byId("scripts-results"), `SOURCE MAP CHECK · ${exposed.length} EXPOSED OF ${maps.length}`, rows,
    exposed.map((item) => item.url).join("\n"));
  setStatus("scripts-status", `Checked ${maps.length} source-map URL(s) with one cookie-free GET each (first 2 KB read).`, exposed.length ? "warn" : "good");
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
      commentRows.push({ label, reveal: () => label.replace(secret.masked, secret.raw) });
    } else {
      commentRows.push(label);
    }
    return { text: safeText, truncated: comment.truncated, tags, ...(secret ? { masked: secret.masked } : {}) };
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

function hqOrigin(value) {
  let url;
  try {
    url = new URL(value.trim());
  } catch {
    throw new Error("Enter a valid Kali HQ HTTPS origin.");
  }
  if (url.protocol !== "https:" || url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
    throw new Error("Use an HTTPS origin only, without credentials, path, query, or fragment.");
  }
  return url.origin;
}

function currentHQConnection() {
  if (!hqConnection) throw new Error("Save the Kali HQ URL and token first.");
  if (hqOrigin(byId("hq-url").value) !== hqConnection.origin) {
    throw new Error("Save the changed Kali HQ URL before connecting.");
  }
  return { ...hqConnection, target: byId("hq-target").value.trim() };
}

async function saveHQConnection() {
  const origin = hqOrigin(byId("hq-url").value);
  const token = byId("hq-token").value.trim();
  if (!/^hqext_[A-Za-z0-9_-]{20,}$/.test(token)) {
    throw new Error("Enter the separate hqext_ token from Kali HQ Settings.");
  }
  const granted = await api.permissions.request({ origins: [originPattern(origin)] });
  if (!granted) throw new Error("Kali HQ host permission was not granted; nothing was saved.");
  await api.storage.local.set({
    pageInspectorHQUrl: origin,
    pageInspectorHQTarget: byId("hq-target").value.trim(),
    pageInspectorHQToken: token,
  });
  hqConnection = { origin, token };
  byId("hq-token").value = "";
  setStatus("hq-status", "Connection saved in this browser profile. The token is stored locally.", "good");
}

async function checkHQScope() {
  const connection = currentHQConnection();
  const host = pageRequestUrl(activeTab().url).hostname;
  if (!host) throw new Error("The active tab has no web host to check.");
  const granted = await api.permissions.request({ origins: [originPattern(connection.origin)] });
  if (!granted) throw new Error("Kali HQ host permission was not granted; no request was made.");
  const result = await hqRequest(connection, `/api/ext/scope?host=${encodeURIComponent(host)}`);
  const target = result.status === "conflict"
    ? ` · in scope for ${result.in_scope_targets.join(", ")} but excluded by ${result.excluded_targets.join(", ")}`
    : result.target ? ` · ${result.target}` : "";
  setStatus("hq-scope-status", `${result.status} · ${result.host}${target}`, result.status === "in scope" ? "good" : "warn");
}

async function sendResultsToHQ() {
  const connection = currentHQConnection();
  if (!connection.target) throw new Error("Enter an existing Kali HQ target name first.");
  const report = exportPayload();
  delete report.results.note;
  if (!Object.keys(report.results).length) throw new Error("There are no inspection results to send.");
  const granted = await api.permissions.request({ origins: [originPattern(connection.origin)] });
  if (!granted) throw new Error("Kali HQ host permission was not granted; no upload was made.");
  const result = await hqRequest(connection, "/api/ext/ingest", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target: connection.target, report }),
  });
  setStatus("hq-status", `Uploaded to ${result.target} · ${result.file}${result.warning ? ` · WARNING: ${result.warning}` : ""}`,
    result.warning ? "warn" : "good");
}

try {
  const saved = await api.storage.local.get([
    "pageInspectorHQUrl",
    "pageInspectorHQTarget",
    "pageInspectorHQToken",
    "autoScopeBadge",
  ]);
  byId("auto-scope-badge").checked = Boolean(saved.autoScopeBadge);
  if (saved.pageInspectorHQUrl) byId("hq-url").value = saved.pageInspectorHQUrl;
  if (saved.pageInspectorHQTarget) byId("hq-target").value = saved.pageInspectorHQTarget;
  if (saved.pageInspectorHQUrl && saved.pageInspectorHQToken) {
    hqConnection = {
      origin: hqOrigin(saved.pageInspectorHQUrl),
      token: saved.pageInspectorHQToken,
    };
    setStatus("hq-status", "Saved connection loaded from this browser profile.", "good");
  }
} catch (error) {
  setStatus("hq-status", error?.message || "Could not load the saved Kali HQ connection.", "warn");
}

byId("auto-scope-badge").addEventListener("change", async (event) => {
  const checkbox = event.currentTarget;
  try {
    if (checkbox.checked) {
      const granted = await api.permissions.request({ permissions: ["tabs"] });
      if (!granted) {
        checkbox.checked = false;
        throw new Error("The tabs permission was not granted; automatic scope lookup remains off.");
      }
      await api.storage.local.set({ autoScopeBadge: true });
      setStatus("hq-status", "Automatic scope badge enabled. Visited hostnames are sent to your Kali HQ.", "good");
    } else {
      await api.storage.local.set({ autoScopeBadge: false });
      await api.permissions.remove({ permissions: ["tabs"] });
      setStatus("hq-status", "Automatic scope badge disabled.", "good");
    }
  } catch (error) {
    checkbox.checked = false;
    setStatus("hq-status", error?.message || "Could not update the automatic scope badge.", "warn");
  }
});

function exportPayload() {
  const results = {};
  for (const section of ["inventory", "headers", "cookies", "indicators", "endpoints", "sourceMaps", "clientHints", "jwtFlags", "reflections", "corsResults", "archive", "technologies", "annotations"]) {
    if (collected[section] !== null) results[section] = collected[section];
  }
  if (byId("include-notes").checked && collected.note) results.note = collected.note;
  if (Object.keys(results).length) results.findings = buildFindings(collected);
  if (!Object.keys(results).length) {
    throw new Error("Run an inspection action before exporting.");
  }
  return {
    schema: "kali-hq-page-inspector/v1",
    exportedAt: new Date().toISOString(),
    pageUrl: collected.pageUrl,
    results,
  };
}

function csvEscape(value) {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  return `"${String(text ?? "").replaceAll('"', '""')}"`;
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
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = `kali-hq-page-inspector-${new Date().toISOString().slice(0, 10)}.${format}`;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 30_000);
  const note = byId("include-notes").checked && payload.results.note ? " The saved note was included." : "";
  setStatus("export-status", `Prepared sanitized ${format.toUpperCase()} export.${note}`, "good");
}

async function bindAction(buttonId, statusId, action) {
  const button = byId(buttonId);
  button.addEventListener("click", async () => {
    button.disabled = true;
    setStatus(statusId, "Working…");
    try {
      await action();
    } catch (error) {
      setStatus(statusId, error?.message || "The action failed.", "warn");
    } finally {
      button.disabled = false;
      renderFindings();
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
await bindAction("hq-save-button", "hq-status", saveHQConnection);
await bindAction("hq-scope-button", "hq-scope-status", checkHQScope);
await bindAction("hq-send-button", "hq-status", sendResultsToHQ);

// ---------------------------------------------------------------- findings, scan, tabs, tracking
function renderFindings() {
  const container = byId("findings");
  const counts = byId("severity-counts");
  if (!container) return;
  const all = buildFindings(collected);
  const visible = byId("hide-info")?.checked ? all.filter((f) => f.severity !== "info") : all;
  counts.replaceChildren(...["high", "medium", "low", "info"].map((sev) => {
    const chip = document.createElement("span");
    chip.className = `sev-chip sev-${sev}`;
    chip.textContent = `${all.filter((f) => f.severity === sev).length} ${sev}`;
    return chip;
  }));
  if (!all.length) {
    const empty = document.createElement("p");
    empty.className = "empty";
    empty.textContent = Object.values(collected).some((v) => v !== null && v !== "")
      ? "No findings from the checks run so far."
      : "Press Scan page to analyse the current tab. Use only on authorized targets.";
    container.replaceChildren(empty);
    return;
  }
  container.replaceChildren(...visible.map((f) => {
    const card = document.createElement("div");
    card.className = `finding ${f.severity}`;
    const head = document.createElement("div");
    head.className = "finding-head";
    const sev = document.createElement("span");
    sev.className = "finding-sev";
    sev.textContent = f.severity;
    const title = document.createElement("span");
    title.className = "finding-title";
    title.textContent = f.title;
    const area = document.createElement("span");
    area.className = "finding-area";
    area.textContent = f.area;
    head.append(sev, title, area);
    card.append(head);
    for (const [cls, text] of [["finding-evidence", f.evidence], ["finding-confirm", f.confirm]]) {
      if (!text) continue;
      const line = document.createElement("div");
      line.className = cls;
      line.textContent = text;
      card.append(line);
    }
    return card;
  }));
}

function findingsText() {
  return buildFindings(collected).map((f) =>
    `[${f.severity.toUpperCase()}] ${f.area}: ${f.title}${f.evidence ? `\n    ${f.evidence}` : ""}${f.confirm ? `\n    → ${f.confirm}` : ""}`).join("\n");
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
    ["Inventory", runInventory], ["Headers", runHeaderCheck], ["Cookies", runCookieCheck],
    ["Technology", runTechnologyCheck], ["Comments", runAnnotationReview], ["Reflections", runReflectionCheck],
    ["Scripts", listScripts], ["Script scan", scanListedScripts],
  ];
  const failed = [];
  try {
    for (const [label, step] of steps) {
      setStatus("scan-status", `Scanning · ${label}…`);
      try {
        await step();
      } catch (error) {
        failed.push(`${label}: ${error?.message || "failed"}`);
      }
      renderFindings();
    }
    if (collected.sourceMaps?.length) {
      setStatus("scan-status", "Scanning · Source maps…");
      try {
        await checkSourceMaps();
      } catch (error) {
        failed.push(`Source maps: ${error?.message || "failed"}`);
      }
    }
  } finally {
    scanning = false;
    renderFindings();
  }
  const total = buildFindings(collected).length;
  setStatus("scan-status", `Scan finished · ${total} finding(s).${failed.length ? ` Skipped: ${failed.join(" | ")}` : ""} Archive and CORS run from their tabs.`,
    failed.length ? "warn" : "good");
}

for (const tabButton of document.querySelectorAll(".tabs button[data-tab]")) {
  tabButton.addEventListener("click", () => {
    for (const other of document.querySelectorAll(".tabs button[data-tab]")) {
      other.setAttribute("aria-selected", String(other === tabButton));
    }
    for (const panel of document.querySelectorAll(".tab-panel")) panel.hidden = panel.dataset.panel !== tabButton.dataset.tab;
  });
}

byId("version").textContent = `v${api.runtime.getManifest?.().version || ""}`;
byId("hide-info").addEventListener("change", renderFindings);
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
await refreshTab();
renderFindings();
