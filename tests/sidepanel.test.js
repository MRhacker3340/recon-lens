import test from "node:test";
import assert from "node:assert/strict";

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
let lastPermissionRequest = null;

function element() {
  return {
    children: [],
    listeners: new Map(),
    addEventListener(name, callback) {
      this.listeners.set(name, callback);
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
  "scan-button", "scan-status", "severity-counts", "findings", "hide-info", "copy-findings-button",
  "tabs-access", "tabs-access-button", "target-host", "version",
  "headers-button", "headers-status", "headers-results",
  "cookies-button", "cookies-status", "cookies-results",
  "scripts-list-button", "scripts-scan-button", "scripts-status", "scripts-results",
  "archive-button", "archive-status", "archive-results",
  "technology-button", "technology-status", "technology-results",
  "annotations-button", "annotations-status", "annotations-results",
  "note-text", "note-tags", "note-confidence", "load-note-button", "save-note-button",
  "delete-note-button", "notes-status", "include-notes", "export-json-button",
  "export-csv-button", "export-status", "hq-url", "hq-target", "hq-token", "hq-save-button",
  "hq-status", "hq-scope-button", "hq-send-button", "hq-scope-status",
  "reflections-button", "reflections-status", "reflections-results", "cors-url",
  "cors-button", "cors-status", "cors-results", "auto-scope-badge",
  "devtools-status", "devtools-results",
  "cors-button", "cors-url", "cors-results", "cors-status",
];
for (const id of ids) elements.set(id, element());

globalThis.location = { search: "", origin: "chrome-extension://test-id" };
globalThis.document = {
  getElementById(id) {
    return elements.get(id) || null;
  },
  querySelectorAll() {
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
      lastPermissionRequest = options;
      return true;
    },
  },
  scripting: {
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
      async remove(key) { delete localStore[key]; },
    },
  },
};

await import("../sidepanel.js");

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
  assert.deepEqual(events, ["permissions.request", "fetch:GET"]);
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
    scripts: [], scriptsTruncated: false, inlineScripts: [], inlineScriptsTruncated: false,
    generators: [], markers: [], comments: [{ text: "/$", truncated: false }, { text: "TODO remove /internal/debug", truncated: false }],
    metaNames: [], commentCount: 2, todoCount: 1, fixmeCount: 0, urlMentionCount: 0, hits: [{ param: "q", context: "script", tag: "script", attr: "", encoded: false }],
  };
  cookieRows = [{ name: "sessionid", value: "v", domain: "example.test", path: "/", secure: true, httpOnly: false, sameSite: "lax" }];
  fetchHandler = async () => response({ headers: [["server", "Apache/2.4.49"]] });
  events.length = 0;
  await click("scan-button");
  assert.equal(events[0], "permissions.request");
  const rendered = findAll(elements.get("findings"), () => true).map((n) => String(n.textContent)).join("\n");
  assert.match(rendered, /sessionid: Session-like cookie lacks HttpOnly/);
  assert.match(rendered, /Parameter "q" reflected in script/);
  assert.match(rendered, /POST form without a CSRF-looking field/);
  assert.match(rendered, /Version disclosure in server/);
  assert.match(rendered, /HTML comment \(todo/);
  assert.doesNotMatch(rendered, /\/\$/);
  assert.match(elements.get("scan-status").textContent, /Scan finished/);
  const chips = elements.get("severity-counts").children.map((c) => c.textContent);
  assert.deepEqual(chips.map((t) => t.split(" ")[1]), ["high", "medium", "low", "info"]);
});

test("archive permission request precedes the archive fetch", async () => {
  events.length = 0;
  fetchHandler = async () => response({ json: [] });
  await click("archive-button");
  assert.deepEqual(events, ["permissions.request", "fetch:GET"]);
});

test("HQ connection asks for that origin before storing its token", async () => {
  elements.get("hq-url").value = "https://hq.example.test";
  elements.get("hq-target").value = "test-target";
  elements.get("hq-token").value = `hqext_${"a".repeat(32)}`;
  events.length = 0;
  await click("hq-save-button");
  assert.deepEqual(events, ["permissions.request", "storage.local.set"]);
  assert.deepEqual(lastPermissionRequest, { origins: ["https://hq.example.test/*"] });
  assert.equal(localStore.pageInspectorHQUrl, "https://hq.example.test");
  assert.equal(localStore.pageInspectorHQTarget, "test-target");
});

test("HQ scope lookup requests the HQ origin before its request", async () => {
  events.length = 0;
  fetchHandler = async () => response({ json: { host: "example.test", status: "in scope", target: "test-target" } });
  await click("hq-scope-button");
  assert.deepEqual(events, ["permissions.request", "fetch:GET"]);
  assert.match(elements.get("hq-scope-status").textContent, /in scope/);
});

test("HQ upload is explicit, omits local notes, and requests permission first", async () => {
  elements.get("note-text").value = "local-only note";
  await click("save-note-button");
  elements.get("include-notes").checked = true;
  fetchHandler = async () => response();
  await click("headers-button");
  events.length = 0;
  fetchHandler = async (_url, options) => {
    assert.equal(options.method, "POST");
    assert.equal(options.credentials, "omit");
    assert.equal(options.redirect, "error");
    assert.equal(options.headers.Authorization, `Bearer ${localStore.pageInspectorHQToken}`);
    const body = JSON.parse(options.body);
    assert.equal(body.target, "test-target");
    assert.equal(body.report.schema, "kali-hq-page-inspector/v1");
    assert.equal(Object.hasOwn(body.report.results, "note"), false);
    assert.equal(JSON.stringify(body.report).includes(localStore.pageInspectorHQToken), false);
    return response({ status: 201, json: { target: "test-target", file: "imports/page-inspector/test.json" } });
  };
  await click("hq-send-button");
  assert.deepEqual(events, ["permissions.request", "fetch:POST"]);
  assert.match(elements.get("hq-status").textContent, /Uploaded to test-target/);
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
  assert.match(elements.get("scripts-status").textContent, /Checked 1 source-map/);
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
