import test from "node:test";
import assert from "node:assert/strict";

const local = {
  autoScopeBadge: false,
  pageInspectorHQUrl: "https://hq.example.test",
  pageInspectorHQToken: `hqext_${"a".repeat(32)}`,
};
const session = {};
const badges = [];
let fetchCount = 0;
let tabUrl = "https://example.test/private/path?token=never-send";
const requestedUrls = [];

globalThis.fetch = async (url, options) => {
  fetchCount += 1;
  requestedUrls.push(String(url));
  assert.equal(options.credentials, "omit");
  assert.equal(options.signal instanceof AbortSignal, true);
  return {
    ok: true,
    status: 200,
    text: async () => JSON.stringify({ host: "example.test", status: "in scope" }),
  };
};
globalThis.browser = {
  tabs: {
    onActivated: { addListener() {} },
    onUpdated: { addListener() {} },
    async get() { return { url: tabUrl }; },
  },
  storage: {
    local: { async get() { return { ...local }; } },
    session: {
      async get(key) { return Object.hasOwn(session, key) ? { [key]: session[key] } : {}; },
      async set(values) { Object.assign(session, values); },
    },
  },
  permissions: { async contains() { return true; } },
  action: {
    async setBadgeText(value) { badges.push(["text", value]); },
    async setBadgeBackgroundColor(value) { badges.push(["color", value]); },
  },
};

const { processTab } = await import("../background.js?background-test");

test("scope badge disabled means no fetch", async () => {
  fetchCount = 0;
  requestedUrls.length = 0;
  local.autoScopeBadge = false;
  await processTab(1, tabUrl);
  assert.equal(fetchCount, 0);
});

test("non-HTTP tabs are ignored without a request", async () => {
  fetchCount = 0;
  requestedUrls.length = 0;
  local.autoScopeBadge = true;
  await processTab(1, "chrome://extensions");
  assert.equal(fetchCount, 0);
});

test("scope lookup sends only the hostname and caches for later tab switches", async () => {
  fetchCount = 0;
  requestedUrls.length = 0;
  badges.length = 0;
  local.autoScopeBadge = true;
  await processTab(1, tabUrl);
  assert.equal(fetchCount, 1);
  assert.deepEqual(requestedUrls, ["https://hq.example.test/api/ext/scope?host=example.test"]);
  assert.equal(badges.some(([kind, value]) => kind === "text" && value.text === "IN"), true);
  await processTab(2, "https://example.test/another/path?secret=value");
  assert.equal(fetchCount, 1);
  assert.equal(session["pageInspectorScope:example.test"].status, "in scope");
});
