import test from "node:test";
import assert from "node:assert/strict";

const elements = new Map();
function element() {
  return {
    children: [], listeners: new Map(), textContent: "", className: "", checked: true,
    addEventListener(name, cb) { this.listeners.set(name, cb); },
    append(...c) { this.children.push(...c); },
    replaceChildren(...c) { this.children = c; },
  };
}
for (const id of ["record-button", "clear-button", "same-site-only", "copy-endpoints-button", "copy-nuclei-button",
  "export-json-button", "panel-status", "panel-results"]) elements.set(id, element());
globalThis.document = { getElementById: (id) => elements.get(id), createElement: () => element(), body: element() };
let listener = null;
globalThis.browser = {
  devtools: {
    inspectedWindow: { eval: async () => ["https://app.example.test/dashboard"] },
    network: { onRequestFinished: { addListener(cb) { listener = cb; }, removeListener() { listener = null; } } },
  },
};
await import("../panel.js");

const text = (node) => [node.textContent, ...(node.children || []).map(text)].join("\n");

test("panel records same-site API calls, strips secrets, flags IDOR candidates", async () => {
  await elements.get("record-button").listeners.get("click")();
  await new Promise((r) => setTimeout(r, 0));
  assert.ok(listener, "recording subscribed to onRequestFinished");
  listener({
    request: {
      method: "POST",
      url: "https://app.example.test/api/users/42/orders?sort=asc&access_token=panel-canary",
      headers: [{ name: "Authorization", value: "Bearer panel-canary" }, { name: "X-Tenant", value: "t1" }],
      postData: { mimeType: "application/json", text: '{"qty":1,"password":"panel-canary"}' },
    },
    response: { status: 200, headers: [{ name: "content-type", value: "application/json" }] },
  });
  listener({ request: { method: "GET", url: "https://cdn.other.test/api/x", headers: [] }, response: { status: 200 } });
  listener({ request: { method: "GET", url: "https://app.example.test/static/app.js", headers: [] }, response: { status: 200 } });
  const out = text(elements.get("panel-results"));
  assert.match(out, /POST \/api\/users\/\{id\}\/orders · 1 · IDOR candidate/);
  assert.match(out, /x-tenant/);
  assert.match(out, /qty/);
  assert.doesNotMatch(out, /panel-canary|authorization|password|cdn\.other\.test|app\.js/i);
});
