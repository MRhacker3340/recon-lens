import test from "node:test";
import assert from "node:assert/strict";
import { hqRequest } from "../hq.js";

const connection = {
  origin: "https://hq.example.test",
  token: `hqext_${"a".repeat(32)}`,
};

const originalFetch = globalThis.fetch;
let requests = [];

test.beforeEach(() => {
  requests = [];
  globalThis.fetch = async (url, options) => {
    requests.push({ url: String(url), options });
    return { status: 200, ok: true, text: async () => JSON.stringify({ status: "in scope" }) };
  };
});

test.after(() => {
  globalThis.fetch = originalFetch;
});

test("valid request is sent only to the configured HTTPS HQ origin", async () => {
  const result = await hqRequest(connection, "/api/ext/scope?host=example.test");
  assert.deepEqual(result, { status: "in scope" });
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, "https://hq.example.test/api/ext/scope?host=example.test");
  assert.equal(requests[0].options.headers.Authorization, `Bearer ${connection.token}`);
  assert.equal(requests[0].options.credentials, "omit");
  assert.equal(requests[0].options.redirect, "error");
});

test("invalid origins and tokens are rejected before sending a request", async () => {
  const invalidConnections = [
    { ...connection, origin: "http://hq.example.test" },
    { ...connection, origin: "https://user:pass@hq.example.test" },
    { ...connection, origin: "https://hq.example.test/path" },
    { ...connection, origin: "https://hq.example.test/" },
    { ...connection, token: "invalid" },
  ];
  for (const invalid of invalidConnections) {
    await assert.rejects(() => hqRequest(invalid, "/api/ext/scope"), TypeError);
  }
  assert.equal(requests.length, 0);
});

test("cross-origin and malformed paths are rejected before attaching the token", async () => {
  const invalidPaths = [
    "//attacker.example/collect",
    "https://attacker.example/collect",
    "\\\\attacker.example\\collect",
    "/\\\\attacker.example/collect",
  ];
  for (const path of invalidPaths) {
    await assert.rejects(() => hqRequest(connection, path), TypeError);
  }
  assert.equal(requests.length, 0);
});
