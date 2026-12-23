import test from "node:test";
import assert from "node:assert/strict";
import { findLibraries, isAtOrAbove, librariesFromGlobals } from "../libs.js";
import { LIBRARIES } from "../libs-data.js";
import { cspVerdict, parsePolicies } from "../csp.js";
import { findServerActions, nextRoutes, parseSourceMap, routeFromChunk, searchSources } from "../sources.js";
import { analyzeSurvival, classifyTable, findSupabase, htmlContext, makeProbe, supabaseTarget } from "../probe.js";

test("library versions compare like Retire.js, betas included", () => {
  for (const [a, b, expected] of [["1.9.0", "1.9.0b1", true], ["1.9.0b1", "1.9.0", false], ["3.0.0", "3.0.0-beta1", true], ["3.0.0-beta1", "3.0.0", false],
    ["1.10.0", "1.9.9", true], ["1.8.0", "1.8", true], ["1.8", "1.8.1", false], ["2.0.0-rc.1", "2.0.0-beta.5", true]]) {
    assert.equal(isAtOrAbove(a, b), expected, `${a} >= ${b}`);
  }
});

test("old libraries are found by file name, banner and global; current ones and excluded builds are not", () => {
  const names = (rows) => rows.map((r) => `${r.name} ${r.version}`);
  assert.deepEqual(names(findLibraries("https://cdn.test/js/jquery-1.8.0.min.js")), ["jquery 1.8.0"]);
  assert.deepEqual(names(findLibraries("https://cdn.test/a.js", "/*! jQuery v3.4.1 | (c) */")), ["jquery 3.4.1"]);
  assert.deepEqual(names(findLibraries("https://cdn.test/jquery/3.4.1/jquery.min.js")), ["jquery 3.4.1"]);
  assert.deepEqual(names(librariesFromGlobals([["jQuery.fn.jquery", "1.8.0"], ["jQuery.fn.jquery", { evil: 1 }], ["made.up", "1.0.0"], "x"])), ["jquery 1.8.0"]);
  assert.deepEqual(findLibraries("https://cdn.test/a.js", "/*! jQuery v99.0.0 | (c) */"), []);
  const eol = (v) => findLibraries(`https://cdn.test/jquery-${v}.js`)[0]?.vulns.some((x) => /End-of-Life/.test(x.summary)) ?? false;
  assert.deepEqual([eol("1.12.4"), eol("1.12.4-aem")], [true, false]);
  assert.ok(LIBRARIES.length > 60);
});

test("checking a 5 MB bundle for libraries stays fast", () => {
  const line = 'function a(b){var c=b.d;return c.e("x",{f:1,g:"1.2.3"})}t.VERSION="2.1.0";this.close=function(){};';
  const source = line.repeat(Math.ceil(5_000_000 / line.length));
  const start = performance.now();
  findLibraries("https://cdn.test/big.js", source);
  const ms = performance.now() - start;
  assert.ok(ms < 4000, `${Math.round(ms)} ms`);
});

test("CSP verdict: none, unsafe-inline, nonce, several policies, fallbacks, Trusted Types, unknown", () => {
  const P = "https://x.test/a";
  const state = (header, kind = "attr", metas = [], sink = false) => cspVerdict({ page: P, policies: parsePolicies(header, metas) }, P, kind, sink).state;
  assert.equal(state(""), "runs");
  assert.equal(state("script-src 'self' 'unsafe-inline'"), "runs");
  assert.equal(state("script-src 'self' 'unsafe-inline' 'nonce-abc'"), "blocked");
  assert.equal(state("script-src 'unsafe-inline' 'strict-dynamic'"), "blocked");
  assert.equal(state("default-src 'self'"), "blocked");
  assert.equal(state("img-src 'self'"), "runs");
  assert.equal(state("script-src 'unsafe-inline', default-src 'self'"), "blocked", "every policy must allow it");
  assert.equal(state("", "attr", ["script-src 'self'"]), "blocked", "meta policy counts");
  assert.equal(state("script-src 'self'; script-src-attr 'unsafe-inline'"), "runs");
  assert.equal(state("script-src 'self'; script-src-attr 'unsafe-inline'", "element"), "blocked");
  assert.deepEqual([state("script-src 'self'", "eval"), state("script-src 'unsafe-eval'", "eval")], ["blocked", "runs"]);
  assert.equal(state("require-trusted-types-for 'script'", "attr", [], true), "blocked");
  assert.equal(state("sandbox"), "blocked");
  assert.equal(cspVerdict({ page: "https://x.test/other", policies: [] }, P, "attr").state, "unknown");
  assert.equal(cspVerdict(null, P, "attr").state, "unknown");
  assert.match(cspVerdict({ page: P, policies: parsePolicies("script-src 'self' https://cdn.jsdelivr.net") }, P, "attr").text, /way round.*jsdelivr/);
  assert.doesNotMatch(cspVerdict({ page: P, policies: parsePolicies("script-src https:, script-src 'self'") }, P, "attr").text, /way round/);
  assert.equal(JSON.stringify(parsePolicies("script-src 'nonce-SECRET'")).includes("SECRET"), false);
});

test("source maps: sections, prefix, missing content, third-party files skipped", () => {
  const map = { version: 3, sources: ["webpack://shop/./src/config.ts", "webpack://shop/./node_modules/x/index.js", "webpack/runtime/chunk", "../lib/a.js"], sourcesContent: ["const a = 1;\nconst apiRoot = '/x';", "vendor", "rt", null] };
  const { files, skipped, missing } = parseSourceMap(`)]}'\n${JSON.stringify(map)}`);
  assert.deepEqual([files.map((f) => f.path), skipped, missing], [["src/config.ts"], 2, 1]);
  assert.equal(parseSourceMap(JSON.stringify({ version: 3, sections: [{ map }, { map: null }] })).files.length, 1);
  assert.deepEqual(parseSourceMap('{"version":3,"sources":[],"mappings":""}').files, []);
  assert.deepEqual(searchSources(files, "APIROOT").map((h) => [h.line, h.text]), [[2, "const apiRoot = '/x';"]]);
});

test("Next.js pages and server actions; page-controlled values are filtered", () => {
  assert.equal(routeFromChunk("https://x.test/_next/static/chunks/app/(shop)/cart/@modal/page-1a2b.js"), "/cart");
  assert.equal(routeFromChunk("static/chunks/app/users/%5Bid%5D/page-9f.js"), "/users/[id]");
  assert.equal(routeFromChunk("static/chunks/app/page-9f.js"), "/");
  assert.deepEqual(nextRoutes(["/", "/_app", "/admin", "javascript:alert(1)", 5, "/<img>"], ['"static/chunks/app/api/export/route-11.js"', "static/chunks/123-abc.js"]), ["/", "/admin", "/api/export"]);
  assert.deepEqual(nextRoutes({ length: 9 }, []), []);
  const id = "7f".repeat(21);
  assert.deepEqual(findServerActions(`(0,r.createServerReference)("${id}",r.callServer,void 0,r.findSourceMapURL,"deleteUser")`), [{ id, name: "deleteUser" }]);
});

test("character test: raw, encoded, escaped, removed, and only the ones that matter in that place", () => {
  const probe = makeProbe("ab12");
  const only = (html) => analyzeSurvival(html, probe);
  const encode = (v) => v.replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&#34;").replaceAll("'", "&#x27;");
  assert.deepEqual(only(`<p>${probe.value}</p>`), [{ context: "page text", chars: { "'": "raw", '"': "raw", "<": "raw", ">": "raw" }, breaksOut: true, note: "" }]);
  assert.equal(only(`<p>${encode(probe.value)}</p>`)[0].breaksOut, false);
  assert.equal(only(`<p>${encode(probe.value)}</p>`)[0].chars["'"], "encoded");
  const quotesRaw = probe.value.replaceAll("<", "").replaceAll(">", "");
  assert.equal(only(`<p>${quotesRaw}</p>`)[0].breaksOut, false, "quotes do nothing in page text");
  assert.equal(only(`<input value="${quotesRaw}">`)[0].breaksOut, true);
  assert.equal(only(`<input value='${quotesRaw.replaceAll("'", "&#39;")}'>`)[0].breaksOut, false, "the other quote does nothing");
  const escaped = quotesRaw.replaceAll('"', '\\"').replaceAll("'", "\\'");
  assert.deepEqual([only(`<script>var a = "${escaped}";</script>`)[0].breaksOut, only(`<script>var a = "${escaped}";</script>`)[0].chars['"']], [false, "escaped"]);
  assert.equal(only(`<script>var a = "${quotesRaw}";</script>`)[0].breaksOut, true);
  assert.equal(only("<p>nothing</p>").length, 0);
  assert.equal(only(`<p>${probe.value.slice(0, 12)}…</p>`)[0].context, "cut short");
  assert.equal(htmlContext('<a title="a > b" href="').name, 'href in "');
});

test("Supabase: only browser keys, only for their own project; admin keys are never used", () => {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const jwt = (payload) => `${b64({ alg: "HS256", typ: "JWT" })}.${b64(payload)}.c2lnbmF0dXJlLXRlc3Q`;
  const ref = "abcdefghijklmnopqrst";
  const url = `https://${ref}.supabase.co`;
  const anon = jwt({ role: "anon", ref });
  const admin = jwt({ role: "service_role", ref });
  const code = `createClient("${url}","${anon}");x("${admin}");db.from("orders").select();db.from('orders');Array.from("abc");s.storage.from("avatars");k("${"sb_" + "secret_"}aaaaaaaaaaaaaaaaaaaaaaaa")`;
  const found = findSupabase(code);
  assert.deepEqual([found.projects, found.tables, found.keys.map((k) => k.key)], [[url], ["orders"], [anon]]);
  assert.equal(supabaseTarget(found).headers.Authorization, `Bearer ${anon}`);
  assert.equal(supabaseTarget(findSupabase(`"${url}" "${admin}"`)), null);
  assert.equal(supabaseTarget(findSupabase(`"${url}" "${jwt({ role: "anon", ref: "zzzzzzzzzzzzzzzzzzzz" })}"`)), null, "another project's key");
  const publishable = `${"sb_" + "publishable_"}aaaaaaaaaaaaaaaaaaaaaaaa`;
  assert.deepEqual(supabaseTarget(findSupabase(`"${url}" "${publishable}"`)).headers, { apikey: publishable });
  assert.equal(supabaseTarget(findSupabase(`"${url}" "https://zzzzzzzzzzzzzzzzzzzz.supabase.co" "${publishable}"`)), null, "unclear which project");
  assert.deepEqual([[200, "0-0/*"], [206, "0-0/12"], [200, "*/*"], [200, null], [401, null], [404, null], [500, null]].map(([s, r]) => classifyTable(s, r).verdict),
    ["open", "open", "none", "unknown", "refused", "missing", "unknown"]);
});

test("character test: event handlers decode entities, URL attributes and template text are not called safe", () => {
  const probe = makeProbe("cd34");
  const first = (html) => analyzeSurvival(html, probe)[0];
  const apos = (to) => probe.value.replaceAll("'", to).replaceAll('"', "&quot;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
  const handler = (value) => first(`<a onmouseover="track('${value}')">`);
  assert.equal(handler(apos("'")).breaksOut, true, "raw");
  assert.equal(handler(apos("&#x27;")).breaksOut, true, "the browser decodes it before running the handler");
  assert.equal(handler(apos("\\'")).breaksOut, false, "escaped for JavaScript");
  assert.equal(handler(apos("&amp;#39;")).breaksOut, false, "encoded twice stays text");
  assert.match(first(`<a href="${apos("&#39;")}">`).note, /javascript:/);
  assert.equal(first(`<a href="/x?q=${apos("&#39;")}">`).note, "");
  assert.match(first(`<script>a = \`${apos("&#39;")}\`</script>`).note, /not judged/);
});

test("libraries: advisories of components with the same name are kept together", () => {
  const banner = "/*! jQuery UI - v1.8.0\n* http://jqueryui.com\n* Includes: jquery.ui.dialog.js, jquery.ui.tooltip.js, jquery.ui.autocomplete.js */";
  const [all, ...rest] = findLibraries("", banner);
  assert.equal(rest.length, 0);
  const one = new Set(all.vulns.map((v) => `${v.id}|${v.summary}`));
  assert.equal(one.size, all.vulns.length);
  for (const part of [/altField/, /^Title cross-site/, /closeText/]) assert.ok(all.vulns.some((v) => part.test(v.summary)), String(part));
});
