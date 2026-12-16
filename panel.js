import {
  extractPostDataNames,
  pathTemplate,
  sanitizeUrl,
  sensitiveParameter,
  stripDevtoolsHeaders,
} from "./analyze.js";

const api = globalThis.browser || globalThis.chrome;
const MAX_ENTRIES = 2_000;
const STATIC_FILE = /\.(?:js|css|png|jpe?g|svg|woff2?|ico|gif|webp|map)$/i;
const groups = new Map();
let recording = false;
let capturedCount = 0;
let capped = false;
let pageOrigin = "";

function byId(id) {
  return document.getElementById(id);
}

function setStatus(message, tone = "") {
  const status = byId("panel-status");
  status.textContent = message;
  status.className = `status ${tone}`.trim();
}

function getHeader(headers, name) {
  return headers.find((header) => String(header.name).toLowerCase() === name)?.value || "";
}

function readQueryNames(value) {
  try {
    return [...new Set([...new URL(value).searchParams.keys()].filter((name) => !sensitiveParameter(name)))]
      .sort((a, b) => a.localeCompare(b));
  } catch {
    return [];
  }
}

function inspectedPageOrigin() {
  // devtools pages can't rely on the tabs API; eval works in Chrome (callback) and Firefox (promise).
  return new Promise((resolve) => {
    const done = (result) => {
      const value = Array.isArray(result) ? result[0] : result;
      try {
        resolve(["http:", "https:"].includes(new URL(value).protocol) ? new URL(value).origin : "");
      } catch {
        resolve("");
      }
    };
    const pending = api.devtools.inspectedWindow.eval("location.href", done);
    if (pending?.then) pending.then(done, () => resolve(""));
  });
}

function capture(entry) {
  if (!recording || capturedCount >= MAX_ENTRIES) return;
  const request = entry.request || {};
  const response = entry.response || {};
  let url;
  try {
    url = new URL(request.url);
  } catch {
    return;
  }
  if (!["http:", "https:"].includes(url.protocol) || STATIC_FILE.test(url.pathname)) return;
  if (byId("same-site-only").checked && pageOrigin && url.origin !== pageOrigin) return;

  const method = String(request.method || "GET").toUpperCase();
  const template = pathTemplate(url.href);
  if (!template) return;
  const key = `${method} ${template}`;
  let group = groups.get(key);
  if (!group) {
    group = {
      method,
      path: template,
      count: 0,
      statuses: new Set(),
      contentTypes: new Set(),
      headerNames: new Set(),
      parameterNames: new Set(),
      urls: new Set(),
      idCandidate: template.includes("{id}"),
    };
    groups.set(key, group);
  }
  group.count += 1;
  if (Number.isFinite(response.status)) group.statuses.add(response.status);
  const contentType = getHeader(response.headers || [], "content-type");
  if (contentType) group.contentTypes.add(contentType.slice(0, 160));
  for (const name of stripDevtoolsHeaders(request.headers || [])) group.headerNames.add(name);
  for (const name of readQueryNames(url.href)) group.parameterNames.add(name);
  const postData = request.postData || {};
  for (const name of extractPostDataNames(postData.text || "", postData.mimeType || "")) {
    group.parameterNames.add(name);
  }
  const safeUrl = sanitizeUrl(url.href);
  if (safeUrl) group.urls.add(safeUrl);
  capturedCount += 1;
  render();
  if (capturedCount >= MAX_ENTRIES) {
    capped = true;
    stopRecording();
    setStatus("Capture capped at 2,000 entries.", "warn");
  } else {
    setStatus(`Recording · ${capturedCount} request(s) captured.`, "good");
  }
}

function exportGroups() {
  return [...groups.values()].map((group) => ({
    method: group.method,
    path: group.path,
    count: group.count,
    statuses: [...group.statuses].sort((a, b) => a - b),
    contentTypes: [...group.contentTypes].sort(),
    headerNames: [...group.headerNames].sort(),
    parameterNames: [...group.parameterNames].sort(),
    urls: [...group.urls].sort(),
    idCandidate: group.idCandidate,
  }));
}

function render() {
  const container = byId("panel-results");
  container.replaceChildren();
  const rows = exportGroups();
  for (const group of rows) {
    const section = document.createElement("section");
    section.className = "result-group";
    const heading = document.createElement("h2");
    heading.className = "result-title";
    heading.textContent = `${group.method} ${group.path} · ${group.count}${group.idCandidate ? " · IDOR candidate" : ""}`;
    const list = document.createElement("ul");
    list.className = "result-list";
    const details = [
      `Status codes: ${group.statuses.join(", ") || "unknown"}`,
      `Content types: ${group.contentTypes.join(", ") || "unknown"}`,
      `Request header names: ${group.headerNames.join(", ") || "none"}`,
      `Parameter names: ${group.parameterNames.join(", ") || "none"}`,
      `Concrete URLs: ${group.urls.join(", ") || "none"}`,
    ];
    for (const detail of details) {
      const item = document.createElement("li");
      item.textContent = detail;
      list.append(item);
    }
    section.append(heading, list);
    container.append(section);
  }
  if (capped) setStatus("Capture capped at 2,000 entries.", "warn");
}

function onRequestFinished(entry) {
  capture(entry);
}

function stopRecording() {
  if (recording) api.devtools.network.onRequestFinished.removeListener(onRequestFinished);
  recording = false;
  byId("record-button").textContent = "Record";
}

async function toggleRecording() {
  if (recording) {
    stopRecording();
    setStatus(`Stopped · ${capturedCount} request(s) captured.`, "good");
    return;
  }
  if (capped) {
    setStatus("Capture is capped. Clear it before recording again.", "warn");
    return;
  }
  if (byId("same-site-only").checked) {
    try {
      pageOrigin = await inspectedPageOrigin();
    } catch {
      setStatus("Could not read the inspected page URL.", "warn");
      return;
    }
    if (!pageOrigin) {
      setStatus("Same-site filter needs an HTTP or HTTPS inspected page.", "warn");
      return;
    }
  }
  recording = true;
  api.devtools.network.onRequestFinished.addListener(onRequestFinished);
  byId("record-button").textContent = "Stop recording";
  setStatus(`Recording · same-site ${byId("same-site-only").checked ? "on" : "off"}.`, "good");
}

async function copyText(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = "Copied";
  } catch {
    button.textContent = "Copy failed";
  }
}

byId("record-button").addEventListener("click", () => { void toggleRecording(); });
byId("clear-button").addEventListener("click", () => {
  groups.clear();
  capturedCount = 0;
  capped = false;
  render();
  setStatus(recording ? "Capture cleared; recording continues." : "Capture cleared.");
});
byId("same-site-only").addEventListener("change", () => {
  if (recording) setStatus("Filter changes apply to new requests only.", "warn");
});
byId("copy-endpoints-button").addEventListener("click", (event) => {
  void copyText(exportGroups().map(({ method, path }) => `${method} ${path}`).join("\n"), event.currentTarget);
});
byId("copy-nuclei-button").addEventListener("click", (event) => {
  const urls = [...new Set(exportGroups().flatMap((group) => group.urls))];
  void copyText(urls.join("\n"), event.currentTarget);
});
byId("export-json-button").addEventListener("click", () => {
  const payload = {
    schema: "kali-hq-page-inspector/v1",
    exportedAt: new Date().toISOString(),
    pageUrl: pageOrigin ? `${pageOrigin}/` : "",
    results: { devtoolsCapture: { groups: exportGroups(), capped } },
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = `kali-hq-devtools-capture-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 30_000);
});

render();
