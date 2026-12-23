import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// Export's 30 s revokeObjectURL timer would keep node alive; unref it in tests only.
const realSetTimeout = globalThis.setTimeout;
globalThis.setTimeout = (fn, ms, ...args) => {
  const timer = realSetTimeout(fn, ms, ...args);
  timer.unref?.();
  return timer;
};
const events = [];
const elements = new Map();
let scriptResult = {
  scripts: ["https://cdn.example.test/app.js?token=do-not-send"],
  scriptsTruncated: false,
  inlineScripts: [],
  inlineScriptsTruncated: false,
};
let cookieRows = [{
  name: "sid",
  value: "cookie-value-canary",
  domain: ".example.test",
  path: "/",
  secure: true,
  httpOnly: true,
  sameSite: "lax",
}];
let fetchHandler = async () => response();
const localStore = {};

function element() {
  return {
    children: [],
    listeners: new Map(),
    attributes: new Map(),
    dataset: {},
    addEventListener(name, callback) {
      this.listeners.set(name, callback);
    },
    setAttribute(name, value) {
      this.attributes.set(name, String(value));
    },
    focus() {
      this.focused = true;
    },
    append(...children) {
      this.children.push(...children);
    },
    replaceChildren(...children) {
      this.children = children;
    },
    remove() {},
    click() {},
    disabled: false,
    checked: false,
    textContent: "",
    value: "",
    className: "",
  };
}

function response({ status = 200, headers = [], type = "basic", body = null, json = [] } = {}) {
  return {
    status,
    ok: status >= 200 && status < 300,
    headers: new Headers(headers),
    type,
    body,
    json: async () => json,
    text: async () => JSON.stringify(json),
  };
}

const ids = [
  "inventory-button", "inventory-status", "inventory-results", "sourcemaps-button",
  "forget-button", "forget-status", "news", "access-a-button", "access-b-button", "access-run-button", "access-stop-button", "access-status", "access-results", "access-list", "access-scope", "dom-button", "dom-status", "dom-results", "login-button", "login-url", "login-status", "login-results", "show-hidden", "hidden-count", "results-page", "storage-button", "storage-status", "storage-results", "scan-button", "scan-status", "severity-counts", "findings", "scan-progress", "hidden-row", "findings-tools", "findings-search", "source-search", "source-results", "chars-names", "chars-button", "chars-status", "chars-results", "supabase-info", "supabase-allowed", "supabase-button", "supabase-status", "supabase-results", "copy-findings-button",
  "export-findings-button", "findings-export-status",
  "tabs-access", "tabs-access-button", "target-host", "version",
  "headers-button", "headers-status", "headers-results",
  "cookies-button", "cookies-status", "cookies-results",
  "scripts-list-button", "scripts-scan-button", "scripts-status", "scripts-results",
  "archive-button", "archive-status", "archive-results",
  "technology-button", "technology-status", "technology-results",
  "annotations-button", "annotations-status", "annotations-results",
  "note-text", "note-tags", "note-confidence", "load-note-button", "save-note-button",
  "delete-note-button", "notes-status", "include-notes", "export-json-button",
  "export-csv-button", "export-status",
  "reflections-button", "reflections-status", "reflections-results", "cors-url",
  "cors-button", "cors-status", "cors-results",
  "devtools-status", "devtools-results",
  "cors-button", "cors-url", "cors-results", "cors-status",
];
for (const id of ids) elements.set(id, element());
const tabNames = ["overview", "recon", "js", "headers", "tests", "notes"];
const tabButtons = tabNames.map((name, index) => {
  const button = element();
  button.dataset.tab = name;
  button.setAttribute("aria-selected", String(index === 0));
  button.setAttribute("tabindex", index === 0 ? "0" : "-1");
  return button;
});
const tabPanels = tabNames.map((name, index) => {
  const panel = element();
  panel.dataset.panel = name;
  panel.hidden = index !== 0;
  return panel;
});

globalThis.location = { search: "", origin: "chrome-extension://test-id" };
globalThis.document = {
  getElementById(id) {
    return elements.get(id) || null;
  },
  querySelectorAll(selector) {
    if (selector === ".tabs button[data-tab]") return tabButtons;
    if (selector === ".tab-panel") return tabPanels;
    return [];
  },
  createElement() {
    return element();
  },
  body: element(),
};
globalThis.fetch = (...args) => {
  events.push(`fetch:${args[1]?.method || "GET"}`);
  return fetchHandler(...args);
};
globalThis.browser = {
  runtime: {
    getURL() { return "chrome-extension://test-extension-id/"; },
  },
  tabs: {
    async reload() {},
    async get() {
      return { id: 7, url: "https://example.test/page?token=private" };
    },
    async query() {
      events.push("tabs.query");
      return [{ id: 7, url: "https://example.test/page?token=private" }];
    },
  },
  runtime: { getManifest: () => ({ version: "0.2.0" }), getURL: (p) => `chrome-extension://test-id/${p}` },
  permissions: {
    async contains() {
      return true;
    },
    async request(options) {
      events.push("permissions.request");
      return true;
    },
  },
  scripting: {
    async getRegisteredContentScripts() { return []; },
    async registerContentScripts() {},
    async unregisterContentScripts() {},
    async executeScript() {
      events.push("scripting.executeScript");
      return [{ result: scriptResult }];
    },
  },
  cookies: {
    async getAll() {
      events.push("cookies.getAll");
      return cookieRows;
    },
  },
  storage: {
    local: {
      async get(keys) {
        return Object.fromEntries([].concat(keys).filter((key) => Object.hasOwn(localStore, key)).map((key) => [key, localStore[key]]));
      },
      async set(values) {
        events.push("storage.local.set");
        Object.assign(localStore, values);
      },
      async remove(keys) { for (const key of [].concat(keys)) delete localStore[key]; },
    },
  },
};

Object.assign(localStore, { pageInspectorHQToken: "hqext_old", pageInspectorHQUrl: "https://hq.example", "page-inspector-note:https://example.test": { text: "keep me" } });
await import("../sidepanel.js");

test("upgrading removes the old Kali HQ connection but keeps notes", () => {
  assert.deepEqual(Object.keys(localStore), ["page-inspector-note:https://example.test"]);
});

test("side-panel tabs support roving keyboard focus and labelled panels", () => {
  let prevented = false;
  tabButtons[0].listeners.get("keydown")({
    key: "ArrowRight",
    preventDefault() { prevented = true; },
  });
  assert.equal(prevented, true);
  assert.equal(tabButtons[1].attributes.get("aria-selected"), "true");
  assert.equal(tabButtons[1].attributes.get("tabindex"), "0");
  assert.equal(tabButtons[1].focused, true);
  assert.equal(tabPanels[1].hidden, false);
  tabButtons[1].listeners.get("keydown")({ key: "End", preventDefault() {} });
  assert.equal(tabButtons.at(-1).attributes.get("aria-selected"), "true");
  tabButtons.at(-1).listeners.get("keydown")({ key: "ArrowRight", preventDefault() {} });
  assert.equal(tabButtons[0].attributes.get("aria-selected"), "true");
  assert.equal(tabPanels[0].hidden, false);
});

test("side-panel markup has named tabs, live statuses, visible focus, and narrow layouts", () => {
  const html = readFileSync(new URL("../sidepanel.html", import.meta.url), "utf8");
  const css = readFileSync(new URL("../sidepanel.css", import.meta.url), "utf8");
  assert.match(html, /<h1 class="eyebrow">RECON LENS/);
  assert.match(html, /<nav class="tabs" role="tablist" aria-label="Recon Lens sections">/);
  for (const name of tabNames) {
    assert.match(html, new RegExp(`id="tab-${name}"[^>]*aria-controls="panel-${name}"`));
    assert.match(html, new RegExp(`id="panel-${name}"[^>]*aria-labelledby="tab-${name}"`));
  }
  assert.doesNotMatch(html, /class="status" role="status" aria-live="polite"(?! aria-atomic="true")/);
  assert.match(css, /:focus-visible/);
  assert.match(css, /@media \(max-width: 420px\)/);
  // Every colour as [light, dark]
  const tokens = Object.fromEntries([...css.matchAll(/--([\w-]+):\s*(?:light-dark\((#[0-9a-f]{6}),\s*(#[0-9a-f]{6})\)|(#[0-9a-f]{6}))/gi)]
    .map(([, name, light, dark, both]) => [name, [light || both, dark || both]]));
  const luminance = (color) => {
    const channels = [1, 3, 5].map((index) => Number.parseInt(color.slice(index, index + 2), 16) / 255);
    const linear = channels.map((channel) => channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4);
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2];
  };
  const contrast = (foreground, background) => {
    const values = [luminance(foreground), luminance(background)].sort((a, b) => b - a);
    return (values[0] + 0.05) / (values[1] + 0.05);
  };
  for (const token of ["accent", "accent-2", "high", "low", "info"]) {
    assert.ok(contrast("#ffffff", tokens[token][0]) >= 4.5, `${token} text contrast`);
  }
  for (const mode of [0, 1]) {
    for (const token of ["text", "text-2", "muted", "link", "high-text", "medium-text", "low-text", "good-text"]) {
      for (const surface of ["panel", "bg", "panel-2"]) {
        assert.ok(contrast(tokens[token][mode], tokens[surface][mode]) >= 4.5, `${token} on ${surface} (${mode ? "dark" : "light"})`);
      }
    }
    assert.ok(contrast(tokens["danger-text"][mode], tokens["danger-bg"][mode]) >= 4.5, "danger contrast");
    assert.ok(contrast(tokens["medium-text"][mode], tokens["warn-bg"][mode]) >= 4.5, "warning contrast");
  }
});

async function click(id) {
  const callback = elements.get(id).listeners.get("click");
  assert.ok(callback, `no click handler for ${id}`);
  await callback();
}

test("cached active-tab metadata lets header permission request happen first", async () => {
  events.length = 0;
  fetchHandler = async () => response();
  await click("headers-button");
  assert.deepEqual(events.slice(0, 2), ["permissions.request", "fetch:GET"]);
  assert.equal(events.includes("tabs.query"), false);
});

test("Scan page also reviews scripts and web storage", async () => {
  scriptResult = {
    pageUrl: "https://example.test/page",
    title: "Test",
    links: [],
    linksTruncated: false,
    forms: [],
    scripts: ["https://cdn.example.test/app.js"],
    scriptsTruncated: false,
    generators: [],
    markers: [],
    comments: [],
    hits: [],
    inlineScripts: [],
    inlineScriptsTruncated: false,
    entries: [{ area: "localStorage", name: "auth_token", value: "storage-canary-value" }, { area: "localStorage", name: "theme", value: "dark" }],
    metaNames: [],
    commentCount: 0,
    todoCount: 0,
    fixmeCount: 0,
    urlMentionCount: 0,
  };
  fetchHandler = async () => response();
  const requestedUrls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (...args) => {
    requestedUrls.push(String(args[0]));
    return originalFetch(...args);
  };
  try {
    await click("scan-button");
  } finally {
    globalThis.fetch = originalFetch;
  }
  assert.equal(requestedUrls.some((url) => url.includes("cdn.example.test")), true);
  assert.match(elements.get("scan-status").textContent, /^Scan finished · \d+ finding\(s\)\. Archive/);
  const stored = findAll(elements.get("storage-results"), () => true).map((n) => String(n.textContent)).join("\n");
  assert.match(stored, /localStorage · auth_token · \*\*\*\*/);
  assert.doesNotMatch(stored, /storage-canary-value/);
});

test("script review lists sources first and requests host access before fetching", async () => {
  events.length = 0;
  scriptResult = {
    scripts: ["https://cdn.example.test/app.js?token=do-not-send"],
    scriptsTruncated: false,
    inlineScripts: [],
    inlineScriptsTruncated: false,
  };
  fetchHandler = async (url) => {
    assert.equal(String(url), "https://cdn.example.test/app.js");
    return response({
      headers: [["content-type", "application/javascript"]],
      body: new Blob(["const safe = true;"]).stream(),
    });
  };
  await click("scripts-list-button");
  assert.deepEqual(events, ["permissions.request", "scripting.executeScript"]);
  events.length = 0;
  await click("scripts-scan-button");
  assert.deepEqual(events, ["permissions.request", "fetch:GET", "scripting.executeScript"]);
});

test("cookie flags request optional permissions before reading metadata", async () => {
  events.length = 0;
  await click("cookies-button");
  assert.deepEqual(events, ["permissions.request", "cookies.getAll"]);
  const displayed = elements.get("cookies-results").children
    .map((group) => group.children.map((child) => child.textContent).join(" "))
    .join(" ");
  assert.equal(displayed.includes("cookie-value-canary"), false);
});

test("hidden inputs show safe values and never export sensitive canaries", async () => {
  const canary = "csrf-hidden-canary";
  scriptResult = {
    pageUrl: "https://example.test/page",
    title: "Test",
    links: [],
    linksTruncated: false,
    forms: [{
      action: "https://example.test/submit",
      method: "POST",
      fields: [
        { name: "csrf_token", type: "hidden", value: canary },
        { name: "userId", type: "hidden", value: "42" },
      ],
    }],
    scripts: [],
    scriptsTruncated: false,
  };
  await click("inventory-button");
  const displayed = findAll(elements.get("inventory-results"), (node) => typeof node.textContent === "string")
    .map((node) => node.textContent).join(" ");
  assert.match(displayed, /csrf_token \(hidden\) = \*\*\*\*/);
  assert.match(displayed, /userId \(hidden\) = 42/);
  assert.equal(displayed.includes(canary), false);

  let exported = "";
  const originalCreate = URL.createObjectURL;
  URL.createObjectURL = (blob) => { exported = blob; return "blob:test"; };
  await click("export-json-button");
  URL.createObjectURL = originalCreate;
  const text = await exported.text();
  assert.equal(text.includes(canary), false);
  assert.match(text, /userId/);
});

test("comment collection masks credential canaries in rendered text and exports", async () => {
  const canary = "ghp_abcdefghijklmnopqrstuvwxyz1234567890";
  scriptResult = {
    comments: [{ text: `TODO: api_key = "${canary}"`, truncated: false }],
    commentCount: 1,
    commentsTruncated: false,
    todoCount: 1,
    fixmeCount: 0,
    urlMentionCount: 0,
    metaNames: [],
  };
  await click("annotations-button");
  const rendered = findAll(elements.get("annotations-results"), (node) => typeof node.textContent === "string")
    .map((node) => node.textContent).join(" ");
  assert.match(rendered, /ghp_…7890/);
  assert.equal(rendered.includes(canary), false);
  const [reveal] = findAll(elements.get("annotations-results"), (node) => node.textContent === "Reveal");
  assert.ok(reveal);

  let exported = "";
  const originalCreate = URL.createObjectURL;
  URL.createObjectURL = (blob) => { exported = blob; return "blob:test"; };
  await click("export-json-button");
  URL.createObjectURL = originalCreate;
  assert.equal((await exported.text()).includes(canary), false);
});

test("reflection check renders only parameter/context metadata from the page collector", async () => {
  scriptResult = { hits: [{ param: "q", context: "script", tag: "script", attr: "", encoded: false }] };
  await click("reflections-button");
  const rendered = findAll(elements.get("reflections-results"), (node) => typeof node.textContent === "string")
    .map((node) => node.textContent).join(" ");
  assert.match(rendered, /HIGH · q · script/);
  assert.match(elements.get("reflections-status").textContent, /Reflection ≠ XSS/);
});

test("header audit sends one GET, follows redirects, and renders graded values + disclosure", async () => {
  events.length = 0;
  fetchHandler = async (_url, options) => {
    assert.equal(options.method, "GET");
    assert.equal(options.redirect, "follow");
    assert.equal(options.credentials, "omit");
    return { ...response({ headers: [["content-security-policy", "script-src 'self' 'unsafe-inline'"], ["server", "nginx/1.18.0"]] }),
      url: "https://example.test/en/page", redirected: true };
  };
  await click("headers-button");
  assert.deepEqual(events, ["permissions.request", "fetch:GET"]);
  const rendered = findAll(elements.get("headers-results"), () => true).map((n) => String(n.textContent)).join("\n");
  assert.match(rendered, /redirected to https:\/\/example\.test\/en\/page/);
  assert.match(rendered, /Content-Security-Policy · weak · 'unsafe-inline' in script-src/);
  assert.match(rendered, /server: nginx\/1\.18\.0/);
  assert.match(rendered, /Strict-Transport-Security · missing/);
});

test("Scan page fills the Overview with severity-ordered findings", async () => {
  scriptResult = {
    pageUrl: "https://example.test/page?q=labmarker", title: "t", links: [], linksTruncated: false,
    forms: [{ action: "https://example.test/login", method: "POST", fields: [{ name: "password", type: "password" }] }],
    scripts: [], scriptsTruncated: false, inlineScripts: [], inlineScriptsTruncated: false, entries: [],
    generators: [], markers: [], comments: [{ text: "/$", truncated: false }, { text: "TODO remove /internal/debug", truncated: false }],
    metaNames: [], commentCount: 2, todoCount: 1, fixmeCount: 0, urlMentionCount: 0, hits: [{ param: "q", context: "script", tag: "script", attr: "", encoded: false }],
  };
  cookieRows = [{ name: "sessionid", value: "v", domain: "example.test", path: "/", secure: true, httpOnly: false, sameSite: "lax" }];
  fetchHandler = async () => response({ headers: [["server", "Apache/2.4.49"]] });
  events.length = 0;
  await click("scan-button");
  assert.equal(events[0], "permissions.request");
  const rendered = findAll(elements.get("findings"), () => true).map((n) => String(n.textContent)).join("\n");
  assert.match(rendered, /Cookie sessionid · Session-like cookie lacks HttpOnly/);
  assert.match(rendered, /Parameter "q" reflected in script/);
  assert.match(rendered, /POST form without a CSRF-looking field/);
  assert.match(rendered, /Version disclosure in server/);
  assert.match(rendered, /HTML comment \(todo/);
  assert.doesNotMatch(rendered, /\/\$/);
  assert.match(elements.get("scan-status").textContent, /Scan finished/);
  const chips = elements.get("severity-counts").children.map((c) => c.children[1].textContent);
  assert.deepEqual(chips, ["high", "medium", "low", "info"]);
});

test("archive permission request precedes the archive fetch", async () => {
  events.length = 0;
  fetchHandler = async () => response({ json: [] });
  await click("archive-button");
  assert.deepEqual(events, ["permissions.request", "fetch:GET"]);
});

test("full and findings-only exports sanitize secrets and keep findings export dedicated", async () => {
  const cookieSecret = "cookie-secret-canary";
  const noteSecret = "notes-secret-canary-1234";
  fetchHandler = async () => response({
    headers: [["set-cookie", `sid=${cookieSecret}`], ["server", "nginx/1.2"]],
  });
  await click("headers-button");
  elements.get("note-text").value = `password = "${noteSecret}"`;
  elements.get("include-notes").checked = true;
  await click("save-note-button");

  const originalCreate = URL.createObjectURL;
  let exported = "";
  URL.createObjectURL = (blob) => {
    exported = blob;
    return "blob:test";
  };
  try {
    await click("export-json-button");
    const fullExport = await exported.text();
    assert.equal(fullExport.includes(cookieSecret), false);
    assert.equal(fullExport.includes(noteSecret), false);
    assert.match(fullExport, /recon-lens\/export\/v1/);

    await click("export-findings-button");
    const findingsExport = await exported.text();
    const findings = JSON.parse(findingsExport);
    assert.equal(findings.schema, "recon-lens/findings/v1");
    assert.ok(Array.isArray(findings.findings));
    assert.equal(Object.hasOwn(findings, "results"), false);
    assert.equal(findingsExport.includes(cookieSecret), false);
    assert.equal(findingsExport.includes(noteSecret), false);
    assert.match(elements.get("findings-export-status").textContent, /findings JSON/);
  } finally {
    URL.createObjectURL = originalCreate;
  }
});

function findAll(node, predicate, found = []) {
  if (node && typeof node === "object") {
    if (predicate(node)) found.push(node);
    for (const child of node.children || []) findAll(child, predicate, found);
  }
  return found;
}

test("Reveal shows the raw secret on click but exports stay masked; .map check asks permission first", async () => {
  const canary = "ghp_abcdefghijklmnopqrstuvwxyz1234567890";
  scriptResult = {
    scripts: [],
    scriptsTruncated: false,
    inlineScripts: [`const key = "${canary}";\n//# sourceMappingURL=https://cdn.example.test/app.js.map`],
    inlineScriptsTruncated: false,
  };
  await click("scripts-list-button");
  await click("scripts-scan-button");
  const results = elements.get("scripts-results");
  assert.equal(findAll(results, (n) => String(n.textContent).includes(canary)).length, 0, elements.get("scripts-status").textContent);
  const [reveal] = findAll(results, (n) => n.textContent === "Reveal");
  assert.ok(reveal, "Reveal button rendered");
  await reveal.listeners.get("click")();
  assert.equal(findAll(results, (n) => String(n.textContent).includes(canary)).length, 1);

  let exported = "";
  const originalCreate = URL.createObjectURL;
  URL.createObjectURL = (blob) => { exported = blob; return "blob:test"; };
  await click("export-json-button");
  URL.createObjectURL = originalCreate;
  const text = await exported.text();
  assert.match(text, /ghp_…7890/);
  assert.equal(text.includes(canary), false);

  events.length = 0;
  fetchHandler = async (url) => {
    assert.equal(String(url), "https://cdn.example.test/app.js.map");
    return response({ body: new Blob(['{"version":3,"sources":[],"mappings":""}']).stream() });
  };
  await click("sourcemaps-button");
  assert.deepEqual(events, ["permissions.request", "fetch:GET"]);
  assert.match(elements.get("scripts-status").textContent, /Checked 1 source map/);
});

test("smoke: no button surfaces a JavaScript error (catches undeclared vars hidden by bindAction)", async () => {
  scriptResult = {
    pageUrl: "https://example.test/page?id=1",
    title: "t",
    links: ["https://example.test/a?userId=2"],
    linksTruncated: false,
    forms: [{ action: "https://example.test/f", method: "POST", fields: [{ name: "csrf", type: "hidden" }] }],
    scripts: ["https://cdn.example.test/app.js"],
    scriptsTruncated: false,
    inlineScripts: ["//# sourceMappingURL=https://cdn.example.test/x.js.map"],
    inlineScriptsTruncated: false,
    generators: [],
    markers: [],
    comments: [],
    metas: [],
    entries: [],
    metaNames: [],
    commentCount: 0,
    todoCount: 0,
    fixmeCount: 0,
    urlMentionCount: 0,
    hits: [],
  };
  fetchHandler = async () => response({
    headers: [["content-type", "application/javascript"]],
    body: new Blob(["fetch('/api/v1/x')"]).stream(),
    json: { host: "example.test", status: "in scope", target: "t", file: "f", in_scope_targets: [], excluded_targets: [] },
  });
  const jsError = /is not defined|is not a function|Cannot read properties|is not iterable|Unexpected token/;
  const buttons = [...elements.keys()].filter((id) => id.endsWith("-button") && elements.get(id).listeners.has("click"));
  assert.ok(buttons.length >= 15, `only ${buttons.length} buttons bound`);
  for (const id of ["scripts-list-button", "scripts-scan-button", ...buttons]) {
    await click(id);
    for (const [statusId, node] of elements) {
      if (statusId.endsWith("-status")) assert.doesNotMatch(node.textContent, jsError, `${id} -> ${statusId}`);
    }
  }
});

test("relative endpoints in a CDN-hosted script resolve against the page origin", async () => {
  scriptResult = {
    scripts: ["https://cdn.example.test/bundle.js"],
    scriptsTruncated: false,
    inlineScripts: [],
    inlineScriptsTruncated: false,
  };
  fetchHandler = async () => response({
    headers: [["content-type", "application/javascript"]],
    body: new Blob(['fetch("/api/v1/users/" + id);']).stream(),
  });
  await click("scripts-list-button");
  await click("scripts-scan-button");
  const rendered = findAll(elements.get("scripts-results"), () => true).map((n) => String(n.textContent)).join("\n");
  assert.match(rendered, /https:\/\/example\.test\/api\/v1\/users\//);
  assert.doesNotMatch(rendered, /https:\/\/cdn\.example\.test\/api\//);
});

test("hidden inputs show values, mask sensitive ones until Reveal, and exports stay masked", async () => {
  scriptResult = {
    pageUrl: "https://example.test/page", title: "t", links: [], linksTruncated: false, scripts: [], scriptsTruncated: false,
    forms: [{ action: "https://example.test/f", method: "POST", fields: [
      { name: "user_id", type: "hidden", value: "42" },
      { name: "csrf_token", type: "hidden", value: "csrf-canary-123" },
    ] }],
  };
  await click("inventory-button");
  const results = elements.get("inventory-results");
  const text = () => findAll(results, () => true).map((n) => String(n.textContent)).join("\n");
  assert.match(text(), /user_id = 42/);
  assert.match(text(), /csrf_token = \*\*\*\*/);
  assert.doesNotMatch(text(), /csrf-canary-123/);
  const reveal = findAll(results, (n) => n.textContent === "Reveal").find(Boolean);
  await reveal.listeners.get("click")();
  assert.match(text(), /csrf_token = csrf-canary-123/);
  let exported;
  const originalCreate = URL.createObjectURL;
  URL.createObjectURL = (blob) => { exported = blob; return "blob:x"; };
  await click("export-json-button");
  URL.createObjectURL = originalCreate;
  assert.equal((await exported.text()).includes("csrf-canary-123"), false);
});

test("CORS probe renders the real verdict (regression: classifyCors was never imported)", async () => {
  fetchHandler = async () => response({ headers: [["access-control-allow-origin", "chrome-extension://test-id"], ["access-control-allow-credentials", "true"]] });
  await click("cors-button");
  const rendered = findAll(elements.get("cors-results"), () => true).map((n) => String(n.textContent)).join("\n");
  assert.match(rendered, /credentials-with-reflection/);
  assert.doesNotMatch(rendered, /request failed/);
});

test("a finding card reveals, and stays hidden once marked not useful, also in exports", async () => {
  const canary = `${"ghp"}_abcdefghijklmnopqrstuvwxyz1234567890`;
  scriptResult = { scripts: [], scriptsTruncated: false, inlineScripts: [`k("${canary}")`, `j("${canary}")`], inlineScriptsTruncated: false };
  await click("scripts-list-button");
  await click("scripts-scan-button");
  const cards = () => elements.get("findings").children.filter((c) => findAll(c, (n) => n.textContent === "GitHub token pattern").length);
  assert.equal(cards().length, 1, "one card for two copies");
  const button = (label) => findAll(cards()[0], (n) => n.textContent === label)[0];
  await button("Reveal").listeners.get("click")();
  assert.equal(findAll(cards()[0], (n) => n.textContent === canary).length, 1);
  await button("Not useful").listeners.get("click")();
  assert.equal(cards().length, 0);
  assert.equal(JSON.stringify(localStore).includes(canary), false);
  let exported;
  const originalCreate = URL.createObjectURL;
  URL.createObjectURL = (blob) => { exported = blob; return "blob:x"; };
  await click("export-findings-button");
  URL.createObjectURL = originalCreate;
  assert.doesNotMatch(await exported.text(), /GitHub token pattern/);
  elements.get("show-hidden").checked = true;
  elements.get("show-hidden").listeners.get("change")();
  await button("Put back").listeners.get("click")();
  assert.equal(cards().length, 1);
  elements.get("show-hidden").checked = false;
});

test("a second scan shows only what is new; history holds no secret and can be forgotten", async () => {
  const canary = `${"ghp"}_zyxwvutsrqponmlkjihgfedcba9876543210`;
  const pageWith = (source) => ({ pageUrl: "https://example.test/page", title: "t", links: [], linksTruncated: false, forms: [], scripts: [], scriptsTruncated: false,
    inlineScripts: [source], inlineScriptsTruncated: false, entries: [], generators: [], markers: [], comments: [], metaNames: [], hits: [],
    commentCount: 0, todoCount: 0, fixmeCount: 0, urlMentionCount: 0 });
  const newCount = () => findAll(elements.get("findings"), (n) => n.textContent === "NEW").length;
  const news = () => findAll(elements.get("news"), () => true).map((n) => String(n.textContent)).join("\n");
  fetchHandler = async () => response();
  await click("forget-button");
  scriptResult = pageWith('fetch("/api/old")');
  await click("scan-button");
  assert.equal(newCount(), 0, "first scan is the starting point");
  scriptResult = pageWith(`fetch("/api/old");fetch("/api/new?id=5");k("${canary}")`);
  await click("scan-button");
  assert.equal(newCount(), 1);
  assert.match(news(), /https:\/\/example\.test\/api\/new/);
  assert.doesNotMatch(news(), /api\/old/);
  assert.equal(JSON.stringify(localStore).includes(canary), false);
  await click("forget-button");
  assert.equal(Object.keys(localStore).some((key) => key.startsWith("recon-lens-history:")), false);
});

const PAGE = { pageUrl: "https://example.test/page", title: "t", links: [], linksTruncated: false, forms: [], scripts: [], scriptsTruncated: false, inlineScripts: [], inlineScriptsTruncated: false,
  entries: [], generators: [], markers: [], comments: [], metaNames: [], hits: [], commentCount: 0, todoCount: 0, fixmeCount: 0, urlMentionCount: 0 };
const textOf = (id) => findAll(elements.get(id), () => true).map((n) => String(n.textContent)).join("\n");

test("source maps: the original code is scanned, one card per value, masked in the viewer, never exported", async () => {
  const shared = `${"ghp"}_sharedabcdefghijklmnopqrstuv123456`;
  const hidden = `${"glpat"}-onlyInOriginalSource12345`;
  scriptResult = { ...PAGE, inlineScripts: [`k("${shared}")\n//# sourceMappingURL=https://cdn.example.test/app.js.map`] };
  const map = { version: 3, sources: ["src/config.ts", "node_modules/x/i.js"], sourcesContent: [`k("${shared}");\nconst gitlab = "${hidden}";\nfetch("/api/only-in-source");`, `const v = "${"glpat"}-vendorvendorvendorvendor"`] };
  fetchHandler = async () => response({ body: new Blob([JSON.stringify(map)]).stream() });
  await click("scripts-list-button");
  await click("scripts-scan-button");
  await click("sourcemaps-button");
  const cards = (title) => findAll(elements.get("findings"), (n) => n.textContent === title).length;
  assert.deepEqual([cards("GitHub token pattern"), cards("GitLab access token")], [1, 1]);
  assert.match(textOf("scripts-results"), /api\/only-in-source/);
  elements.get("source-search").value = "gitlab";
  await elements.get("source-search").listeners.get("change")();
  assert.match(textOf("source-results"), /src\/config\.ts:2/);
  const file = findAll(elements.get("source-results"), (n) => n.textContent === "src/config.ts:2")[0];
  await file.listeners.get("click")();
  assert.match(textOf("source-results"), /HIDDEN/);
  for (const id of ["source-results", "scripts-results", "findings"]) assert.doesNotMatch(textOf(id), new RegExp(`${hidden}|${shared}`), id);
  let exported;
  const originalCreate = URL.createObjectURL;
  URL.createObjectURL = (blob) => { exported = blob; return "blob:x"; };
  await click("export-json-button");
  URL.createObjectURL = originalCreate;
  assert.doesNotMatch(await exported.text(), new RegExp(`${hidden}|only-in-source\"\\)`));
  assert.equal(JSON.stringify(localStore).includes(hidden), false);
  elements.get("source-search").value = "";
});

test("Supabase check: needs the tick, sends HEAD only to the site's own project, never the admin key", async () => {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const ref = "abcdefghijklmnopqrst";
  const jwt = (role) => `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ role, ref })}.c2lnbmF0dXJlLXRlc3Q`;
  scriptResult = { ...PAGE, inlineScripts: [`c("https://${ref}.supabase.co","${jwt("service_role")}","${jwt("anon")}");d.from("orders");d.from("secrets")`] };
  const sent = [];
  fetchHandler = async (url, options) => {
    sent.push([String(url), options]);
    return response({ headers: [["content-range", String(url).includes("orders") ? "0-0/*" : "*/*"]] });
  };
  await click("scripts-list-button");
  await click("scripts-scan-button");
  elements.get("supabase-allowed").checked = false;
  await click("supabase-button");
  assert.equal(sent.length, 0);
  elements.get("supabase-allowed").checked = true;
  await click("supabase-button");
  assert.deepEqual(sent.map(([url, o]) => [url, o.method, o.credentials]), ["orders", "secrets"].map((t) => [`https://${ref}.supabase.co/rest/v1/${t}?select=*&limit=1`, "HEAD", "omit"]));
  assert.ok(sent.every(([, o]) => o.headers.apikey === jwt("anon") && !JSON.stringify(o.headers).includes(jwt("service_role"))));
  assert.match(textOf("findings"), /Table "orders" shows rows without login/);
  assert.doesNotMatch(textOf("findings"), /Table "secrets"/);
});

test("character test: skips tokens, one request per name, says 'not tested' for a firewall page", async () => {
  const sent = [];
  fetchHandler = async (url) => {
    const params = new URL(url).searchParams;
    sent.push([...params.keys()].join());
    if (params.has("waf")) return response({ status: 403, headers: [["content-type", "text/html"]] });
    return { ...response({ headers: [["content-type", "text/html"]], body: new Blob([`<p>${params.get("q") || ""}</p>`]).stream() }), url: "https://example.test/page" };
  };
  elements.get("chars-names").value = "q, waf, access_token";
  await click("chars-button");
  elements.get("chars-names").value = "";
  assert.deepEqual(sent.filter(Boolean), ["q", "waf"]);
  assert.match(textOf("chars-results"), /CAN BREAK OUT · q · page text/);
  assert.match(textOf("chars-results"), /waf · not tested: the site answered HTTP 403/);
  assert.match(textOf("findings"), /Parameter "q" can break out of page text/);
});

test("source maps: a huge one is still a finding, a broken one says so, and pressing twice adds nothing", async () => {
  const names = ["huge", "broken", "good"];
  scriptResult = { ...PAGE, inlineScripts: names.map((n) => `//# sourceMappingURL=https://cdn.example.test/${n}.js.map`) };
  const good = { version: 3, sources: ["src/a.ts"], sourcesContent: [`k("${"glpat"}-pressedTwice1234567890")`] };
  fetchHandler = async (url) => {
    if (String(url).includes("huge")) return response({ headers: [["content-length", "90000000"]], body: new Blob(['{"version":3,"sources":["a"]']).stream() });
    if (String(url).includes("broken")) return response({ body: new Blob(['{"version":3,"sources":[']).stream() });
    return response({ body: new Blob([JSON.stringify(good)]).stream() });
  };
  await click("scripts-list-button");
  await click("scripts-scan-button");
  await click("sourcemaps-button");
  const rows = () => textOf("scripts-results").match(/INDICATORS · \d+/)[0];
  const before = rows();
  assert.match(textOf("findings"), /huge\.js\.map[\s\S]*too large to rebuild/);
  assert.match(textOf("findings"), /broken\.js\.map[\s\S]*could not be read/);
  await click("sourcemaps-button");
  assert.equal(rows(), before);
});

test("CSP: a firewall page or a login redirect gives 'unknown' with the reason, not 'none'", async () => {
  scriptResult = { ...PAGE, hits: [{ param: "q", context: "attr:onclick", tag: "a", attr: "onclick", encoded: false }] };
  await click("reflections-button");
  fetchHandler = async () => response({ status: 403 });
  await click("headers-button");
  assert.match(textOf("findings"), /CSP unknown[^\n]*HTTP 403/);
  fetchHandler = async () => ({ ...response(), url: "https://example.test/login", redirected: true });
  await click("headers-button");
  assert.match(textOf("findings"), /CSP unknown[^\n]*\/login/);
  assert.doesNotMatch(textOf("findings"), /CSP: none/);
});

test("libraries on script sites that were not allowed are still recognised by address", async () => {
  scriptResult = { ...PAGE, scripts: ["https://cdn.blocked.test/jquery-1.8.0.min.js"] };
  fetchHandler = async () => { throw new Error("blocked"); };
  await click("scripts-list-button");
  await click("scripts-scan-button");
  assert.match(textOf("findings"), /jquery 1\.8\.0: \d+ known issue/);
});

test("the Supabase permission tick does not carry over to another project", async () => {
  const code = (ref) => `"https://${ref}.supabase.co" "${"sb_" + "publishable_"}aaaaaaaaaaaaaaaaaaaaaaaa";d.from("t1")`;
  fetchHandler = async () => response();
  for (const ref of ["aaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbb"]) {
    scriptResult = { ...PAGE, inlineScripts: [code(ref)] };
    await click("scripts-list-button");
    await click("scripts-scan-button");
    assert.equal(elements.get("supabase-allowed").checked, false, ref);
    elements.get("supabase-allowed").checked = true;
  }
});
