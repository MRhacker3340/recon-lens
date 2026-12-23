import test from "node:test";
import assert from "node:assert/strict";
import { classifyAccess, gradeRows, hasObjectId, identifiesUser, isAuthHeader, looksRisky, parseScope, scopeAllows, sharedData } from "../access.js";
import { analyzeLoginUrl, buildFindings, findLoginUrls, isRedirectParameter } from "../analyze.js";

test("scope: exact hosts and *. only; look-alikes and other protocols are refused", () => {
  const scope = parseScope("app.example.com\n*.api.example.com");
  assert.equal(scopeAllows("https://app.example.com/x", scope), true);
  assert.equal(scopeAllows("https://eu.api.example.com/x", scope), true);
  for (const bad of ["https://example.com/", "https://app.example.com.evil.test/", "https://evilapi.example.com/", "https://api.example.com/", "ftp://app.example.com/", "nonsense", "https://app.example.com@evil.test/"]) {
    assert.equal(scopeAllows(bad, scope), false, bad);
  }
  for (const bad of ["", "*", "*.com", "https://app.example.com/", "app.example.com/path"]) assert.throws(() => parseScope(bad), Error, bad);
});

test("GET links that may change something start unticked", () => {
  for (const url of ["/logout", "/account/delete?id=1", "/api/sign-out", "/newsletter/unsubscribe", "/x?action=remove"]) assert.equal(looksRisky(`https://a.test${url}`), true, url);
  for (const url of ["/api/orders/12", "/api/users?page=2", "/api/profile"]) assert.equal(looksRisky(`https://a.test${url}`), false, url);
});

test("object ids and login headers are recognised", () => {
  for (const url of ["/orders/12", "/u/3f2b8c1e-1111-4222-8333-123456789abc", "/x?user_id=9", "/x?orgId=9"]) assert.equal(hasObjectId(`https://a.test${url}`), true, url);
  assert.equal(hasObjectId("https://a.test/config?page=2"), false);
  assert.deepEqual(["Authorization", "X-Api-Key", "x-access-token", "X-Tenant"].map(isAuthHeader), [true, true, true, false]);
});

const json = (status, data) => ({ status, body: JSON.stringify(data) });
const order = { id: 12, email: "a@x.test", total: 40, created_at: "2026-01-01" };
const url = "https://a.test/orders/12";

test("access verdicts: open, blocked, public, own data, part, and unknowns", () => {
  const a = json(200, order);
  const verdict = (b, visitor, u = url) => classifyAccess(a, b, visitor, u);
  assert.deepEqual([verdict(a, json(401, {})).verdict, verdict(a, json(401, {})).severity], ["open", "high"]);
  assert.equal(verdict(a, json(401, {}), "https://a.test/config").severity, "medium");
  assert.equal(verdict(json(403, {}), null).verdict, "blocked");
  assert.equal(verdict(a, a).verdict, "public");
  assert.equal(verdict(json(200, { id: 13, email: "b@x.test", total: 7 }), json(401, {})).verdict, "own");
  assert.equal(verdict(json(200, { id: 12, email: "hidden", total: 40 }), json(401, {})).verdict, "part");
  assert.equal(verdict({ status: 0, body: "", error: "timeout" }, null).verdict, "error");
  assert.match(verdict(a, { status: 0, body: "", error: "x" }).detail, /visitor check failed/);
  assert.equal(classifyAccess(json(200, {}), json(200, {}), null, url).verdict, "error");
});

test("a 200 page that only says 'not allowed' is not A's data; changing timestamps are ignored", () => {
  assert.equal(classifyAccess(json(200, order), json(200, { error: "not allowed" }), null, url).verdict, "own");
  assert.equal(sharedData(JSON.stringify(order), JSON.stringify({ ...order, created_at: "2027-09-09" })).ratio, 1);
  assert.ok(sharedData("<p>Ann</p><p>1 Road</p><script>n=1</script>", "<p>Ann</p><p>1 Road</p><script>n=2</script>").ratio === 1);
});

test("login links: missing state, implicit flow, weak PKCE; good links stay quiet", () => {
  const base = "https://id.test/authorize?client_id=x&redirect_uri=https://a.test/cb";
  const titles = (u) => analyzeLoginUrl(u).issues.map((i) => `${i.severity}:${i.title}`);
  assert.deepEqual(titles(`${base}&response_type=code&state=1&code_challenge=c&code_challenge_method=S256`), []);
  assert.ok(titles(`${base}&response_type=code`).includes("low:Login link without state"));
  assert.ok(titles(`${base}&response_type=code&code_challenge=c&code_challenge_method=S256`).includes("info:Login link without state"));
  assert.ok(titles(`${base}&response_type=token&state=1`).some((t) => /implicit/.test(t)));
  assert.ok(titles(`${base}&response_type=code&state=1&code_challenge=c`).some((t) => /plain/.test(t)));
  assert.equal(analyzeLoginUrl("https://a.test/page?id=1"), null);
  assert.equal(findLoginUrls(`x="${base}&response_type=code"`).length, 1);
  assert.deepEqual(["next", "return_url", "redirect_uri", "RelayUrl", "q", "context"].map(isRedirectParameter), [true, true, true, false, false, false]);
});

test("DOM flows: page code is reported, encoded query use is not; the live listener check replaces the static guess", () => {
  const flow = (extra) => ({ source: "?q", sink: "innerHTML", type: "html", at: "https://a.test/app.js:1:2", ...extra });
  const findings = buildFindings({
    clientCandidates: [{ source: "app.js", line: 1, column: 1, contextLength: 500 }],
    dom: {
      flows: [flow({}), flow({ at: "https://a.test/app.js:9:9" }), flow({ sink: "fetch", type: "request", inPath: true }), flow({ sink: "XMLHttpRequest", type: "request", inPath: false })],
      listeners: [{ checksOrigin: true, code: "a", at: "x" }, { checksOrigin: false, code: "b", at: "y" }],
    },
  });
  assert.deepEqual(findings.map((f) => f.area).sort(), ["DOM XSS", "Path traversal", "postMessage"]);
  assert.equal(findings.find((f) => f.area === "DOM XSS").locations.length, 2);
});

test("without proof that the account changed, nothing is graded above low", () => {
  const open = { verdict: "open", severity: "high" };
  assert.deepEqual([gradeRows([open, { verdict: "public" }]).proven, gradeRows([open]).rows[0].severity], [false, "low"]);
  for (const verdict of ["own", "blocked"]) assert.deepEqual([gradeRows([open, { verdict }]).proven, gradeRows([open, { verdict }]).rows[0].severity], [true, "high"]);
  assert.deepEqual(["authorization", "x-access-token", "x-api-key", "x-csrf-token", "apikey"].map(identifiesUser), [true, true, false, false, false]);
});

test("stored finding ids never contain page text", () => {
  const canary = "pw-canary-in-handler";
  const findings = buildFindings({
    dom: { flows: [], listeners: [{ checksOrigin: false, code: `(e) => login("${canary}")`, at: "x" }] },
    annotations: { comments: [{ text: `TODO ${canary}`, tags: ["todo"] }] },
  });
  assert.equal(findings.length, 2);
  assert.equal(JSON.stringify(findings.map((f) => f.id)).includes(canary), false);
  assert.notEqual(findings[0].id, findings[1].id);
});

test("an address value that becomes a whole link is reported, a partial one is not", () => {
  const flow = (wholeUrl) => buildFindings({ dom: { listeners: [], flows: [{ source: "?next", sink: "page address (location)", type: "url", at: "x", wholeUrl }] } });
  assert.equal(flow(true).length, 1);
  assert.equal(flow(false).length, 0);
});
