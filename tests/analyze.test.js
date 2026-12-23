import test from "node:test";
import assert from "node:assert/strict";
import {
  maskSecrets,
  auditSecurityHeaders,
  archiveHostSearchUrl,
  buildFindings,
  classifyArchiveRows,
  isNoiseComment,
  archiveSearchUrl,
  archiveSnapshotUrl,
  analyzeCookieFlags,
  classifyComment,
  classifyCors,
  detectTechnologies,
  decodeJwt,
  analyzeClientSideHints,
  extractJsEndpoints,
  extractParameterNames,
  extractPostDataNames,
  findMessageListenerCandidates,
  formatEndpoints,
  findSecretIndicators,
  findReferences,
  isSourceMapBody,
  findSourceMapReference,
  isS3Reference,
  missingSecurityHeaders,
  pageRequestUrl,
  pathTemplate,
  rankReflection,
  sanitizeUrl,
  sanitizeExportData,
  securityHeaderStatus,
  sensitiveParameter,
  stripDevtoolsHeaders,
} from "../analyze.js";

test("URL display redacts credentials, sensitive parameters, and fragments", () => {
  assert.equal(
    sanitizeUrl("https://user:pass@example.test/page?token=private&code=secret&lang=en#access-token"),
    "https://example.test/page?token=%5BREDACTED%5D&code=%5BREDACTED%5D&lang=en",
  );
});

test("URL display keeps useful non-secret parameter names and values", () => {
  assert.equal(
    sanitizeUrl("https://example.test/?userId=42&country_code=US&author=alice&state=ny"),
    "https://example.test/?userId=42&country_code=US&author=alice&state=ny",
  );
  assert.equal(
    sanitizeUrl("https://example.test/?api_key=one&access-key=two&session_id=three&SAMLResponse=four"),
    "https://example.test/?api_key=%5BREDACTED%5D&access-key=%5BREDACTED%5D&session_id=%5BREDACTED%5D&SAMLResponse=%5BREDACTED%5D",
  );
});

test("export sanitization masks credential fields, known secret patterns, headers, and URL secrets", () => {
  const canary = `ghp_${"x".repeat(30)}`;
  const safe = sanitizeExportData({
    pageUrl: `https://${"user"}:${"not-secret"}@example.test/page?token=private&view=public`,
    credentials: { password: "password-canary", api_key: canary },
    headers: [["set-cookie", "sid=session-canary"], ["server", "nginx/1.2"]],
    responseHeaders: {
      "set-cookie": "sid=object-cookie-canary",
      cookie: "sid=object-request-canary",
      "proxy-authorization": "Basic object-auth-canary",
    },
    note: `api_key = "${canary}"`,
    authorization: canary,
    keyMaterial: [
      "-----BEGIN DSA PRIVATE KEY-----\ndsa-body-canary\n-----END DSA PRIVATE KEY-----",
      "-----BEGIN ENCRYPTED PRIVATE KEY-----\nencrypted-body-canary\n-----END ENCRYPTED PRIVATE KEY-----",
    ],
  });
  const json = JSON.stringify(safe);
  for (const secret of [
    canary, "password-canary", "private", "session-canary", "not-secret",
    "object-cookie-canary", "object-request-canary", "object-auth-canary",
    "dsa-body-canary", "encrypted-body-canary",
  ]) {
    assert.equal(json.includes(secret), false, `${secret} must be redacted`);
  }
  assert.match(json, /view=public/);
  assert.match(json, /nginx\/1\.2/);
});

test("header checks account for HTTPS and CSP frame-ancestors", () => {
  const headers = [
    ["content-security-policy", "default-src 'self'; frame-ancestors 'none'"],
    ["x-content-type-options", "nosniff"],
  ];
  assert.deepEqual(missingSecurityHeaders("https:", headers), ["Strict-Transport-Security"]);
  assert.deepEqual(
    missingSecurityHeaders("http:", [["x-frame-options", "DENY"]]),
    ["Content-Security-Policy", "X-Content-Type-Options"],
  );
});

test("header detail reports present, missing, and not-applicable states", () => {
  assert.deepEqual(
    securityHeaderStatus("http:", [["x-frame-options", "DENY"]]).map(({ name, status }) => [name, status]),
    [
      ["Content-Security-Policy", "missing"],
      ["Strict-Transport-Security", "not applicable"],
      ["X-Content-Type-Options", "missing"],
      ["Clickjacking protection", "present"],
    ],
  );
});

test("cookie analysis returns flag metadata only and never propagates values", () => {
  const result = analyzeCookieFlags([{
    name: "sid",
    value: "cookie-value-canary",
    domain: "example.test",
    path: "/",
    secure: false,
    httpOnly: false,
    sameSite: "unspecified",
    expirationDate: undefined,
  }], "https:");
  assert.deepEqual(result, [{
    name: "sid",
    domain: "example.test",
    path: "/",
    secure: false,
    httpOnly: false,
    sameSite: "unspecified",
    session: true,
    expires: null,
    flags: [
      "Session-like cookie lacks HttpOnly",
      "Cookie lacks Secure on HTTPS page",
      "SameSite is missing or unspecified",
    ],
  }]);
  assert.equal(JSON.stringify(result).includes("cookie-value-canary"), false);
  assert.equal(Object.hasOwn(result[0], "value"), false);
});

test("technology clues include exposed versions without claiming unknown versions", () => {
  const technologies = detectTechnologies({
    generators: ["WordPress 6.4.2"],
    scripts: [
      "https://cdn.example.test/jquery-3.7.1.min.js?token=not-used",
      "https://app.example.test/_next/static/chunks/app.js",
    ],
    markers: ["ng-version=17.2.1"],
  });
  assert.deepEqual(
    technologies.map(({ name, version }) => [name, version]),
    [
      ["Angular", "17.2.1"],
      ["jQuery", "3.7.1"],
      ["Next.js", "not exposed"],
      ["WordPress", "6.4.2"],
    ],
  );
  assert.equal(JSON.stringify(technologies).includes("not-used"), false);
});

test("S3 references are recognized only from URLs already present", () => {
  assert.equal(isS3Reference("https://my-bucket.s3.us-east-1.amazonaws.com/image.png"), true);
  assert.equal(isS3Reference("https://example.test/?url=https://s3.amazonaws.com/bucket"), false);
});

test("parameter harvesting returns names only, including hidden field names", () => {
  const result = extractParameterNames(
    "https://example.test/page?userId=42",
    ["https://example.test/next?country_code=US"],
    [{ action: "/submit?code=private", fields: [{ name: "csrf", type: "hidden" }, { name: "email", type: "email" }] }],
  );
  assert.deepEqual(result, {
    all: ["code", "country_code", "csrf", "email", "userId"].sort((a, b) => a.localeCompare(b)),
    hidden: ["csrf"],
  });
  assert.equal(JSON.stringify(result).includes("private"), false);
});

test("sensitive parameter detection covers hidden credential fields without hiding IDs", () => {
  assert.equal(sensitiveParameter("csrf_token"), true);
  assert.equal(sensitiveParameter("userId"), false);
});

test("JS endpoint extraction deduplicates routes and redacts query secrets", () => {
  const source = `
    fetch("/api/v1/users?token=canary");
    axios.get("https://api.example.test/graphql");
    request.open("GET", "/items");
    const operation = "query SearchUsers { users { id } }";
  `;
  const result = extractJsEndpoints(source, "https://example.test/page");
  assert.deepEqual(result.endpoints.map(({ url }) => url), [
    "https://example.test/api/v1/users?token=%5BREDACTED%5D",
    "https://api.example.test/graphql",
    "https://example.test/items",
  ]);
  assert.deepEqual(result.operations, ["query SearchUsers"]);
  assert.equal(JSON.stringify(result).includes("canary"), false);
});

test("endpoint formats quote curl URLs and deduplicate ffuf paths", () => {
  assert.equal(
    formatEndpoints(["https://example.test/a'b?x=1"], "curl"),
    "curl -sk 'https://example.test/a'\\''b?x=1'",
  );
  assert.equal(
    formatEndpoints([
      "https://example.test/api/users",
      "https://example.test/api/users",
      "https://example.test/api/orders",
    ], "ffuf", "https://example.test"),
    "/api/users\n/api/orders",
  );
  assert.equal(
    formatEndpoints(["https://example.test/api/users"], "nuclei"),
    "https://example.test/api/users",
  );
});

test("reflection ranking prioritizes script and event attributes but lowers encoded/text hits", () => {
  const cases = [
    [{ context: "script", encoded: false }, "high"],
    [{ context: "attr:onclick", encoded: false }, "high"],
    [{ context: "attr:href", encoded: false }, "high"],
    [{ context: "attr:title", encoded: false }, "medium"],
    [{ context: "url", attr: "src", encoded: false }, "medium"],
    [{ context: "text", encoded: false }, "low"],
    [{ context: "attr:onclick", encoded: true }, "low"],
  ];
  for (const [hit, expected] of cases) assert.equal(rankReflection(hit), expected);
});

test("CORS classification distinguishes reflected extension origin, wildcard, and inconclusive", () => {
  assert.equal(classifyCors("chrome-extension://id", "true", "chrome-extension://id"), "credentials-with-reflection");
  assert.equal(classifyCors("chrome-extension://id", "false", "chrome-extension://id"), "reflects-arbitrary-origin");
  assert.equal(classifyCors("*", "false", "chrome-extension://id"), "wildcard");
  assert.equal(classifyCors("", "", null), "inconclusive (no Origin sent)");
  assert.match(classifyCors("", "", "chrome-extension://id"), /^no CORS headers/);
  assert.equal(classifyCors("https://different.example", "", "chrome-extension://id"), "fixed allowlist only (https://different.example)");
});

test("offline JWT decoding validates JSON and reports algorithm, expiry, and privileged claims", () => {
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const token = (header, payload) => `${encode(header)}.${encode(payload)}.signature`;
  const decoded = decodeJwt(token({ alg: "NONE", kid: "key-1" }, { exp: 1, role: "admin" }));
  assert.deepEqual(decoded.flags, ["alg-none", "expired", "kid-present", "privileged-claim"]);
  assert.deepEqual(decodeJwt(token({ alg: "HS256" }, {})).flags, ["symmetric-alg", "no-exp"]);
  assert.equal(decodeJwt("garbage.not-json.signature"), null);
});

test("DevTools capture templates paths and retains only safe header/body names", () => {
  assert.equal(
    pathTemplate("https://example.test/api/users/42/orders/9f1caa7721ff1234567890abcdef1234"),
    "/api/users/{id}/orders/{token}",
  );
  const names = stripDevtoolsHeaders([
    { name: "accept", value: "application/json" },
    { name: "authorization", value: "Bearer devtools-canary" },
    { name: "cookie", value: "devtools-cookie-canary" },
    { name: "x-api-key", value: "devtools-key-canary" },
    { name: "x-csrf-token", value: "devtools-csrf-canary" },
    { name: "x-request-id", value: "id" },
  ]);
  assert.deepEqual(names, ["accept", "x-request-id"]);
  assert.equal(JSON.stringify(names).includes("canary"), false);
  assert.deepEqual(
    extractPostDataNames('{"name":"alice","profile":{"userId":42,"csrf_token":"secret"}}', "application/json"),
    ["name", "profile", "profile.userId"],
  );
  assert.deepEqual(
    extractPostDataNames("name=alice&csrf_token=secret", "application/x-www-form-urlencoded"),
    ["name"],
  );
});

test("source map detection reports references without exposing source values", () => {
  assert.equal(
    findSourceMapReference("/*# sourceMappingURL=app.js.map */", "https://cdn.example.test/js/app.js"),
    "https://cdn.example.test/js/app.js.map",
  );
  assert.equal(
    findSourceMapReference("", "https://cdn.example.test/app.js", "maps/app.map"),
    "https://cdn.example.test/maps/app.map",
  );
  assert.equal(findSourceMapReference("//# sourceMappingURL=data:application/json;base64,abc", "https://e.test/a.js"), "");
});

test("client-side hints report counts, not source snippets", () => {
  const hints = analyzeClientSideHints(
    `window.addEventListener("message", handler); if (event.origin === origin) el.innerHTML = data; eval(x); location.href = next;`,
  );
  assert.deepEqual(hints, [
    { type: "message listeners", count: 1 },
    { type: "origin-check references", count: 1 },
    { type: "innerHTML references", count: 1 },
    { type: "eval references", count: 1 },
    { type: "location references", count: 1 },
  ]);
});

test("message-listener candidate points to the source location and checks only bounded nearby text", () => {
  const source = `const before = true;\nwindow.addEventListener("message", handler);\nconst after = true;`;
  assert.deepEqual(findMessageListenerCandidates(source), [{ line: 2, column: 8, contextLength: 500 }]);
  assert.deepEqual(
    findMessageListenerCandidates('window.addEventListener("message", event => { if (event.origin === allowed) handle(event); });'),
    [],
  );
  const findings = buildFindings({
    clientCandidates: [{ source: "app.js", line: 2, column: 8, contextLength: 500 }],
  });
  assert.equal(findings[0].severity, "low");
  assert.match(findings[0].evidence, /app\.js:2:8/);
  assert.match(findings[0].confirm, /Static heuristic only.*no message was sent/);
});

test("page requests omit query, fragment, and URL credentials", () => {
  assert.equal(
    pageRequestUrl("https://user:pass@example.test/path?token=private#section").href,
    "https://example.test/path",
  );
});

test("secret indicator results never include matched values", () => {
  const canary = "ghp_abcdefghijklmnopqrstuvwxyz1234567890";
  const prefix = 'const key = "';
  const source = `const ignored = true;\n${prefix}${canary}";`;
  const report = findSecretIndicators(source);
  assert.deepEqual(report.matches, [{
    type: "GitHub token pattern",
    confidence: "high",
    masked: "ghp_…7890",
    line: 2,
    column: prefix.length + 1,
  }]);
  assert.notEqual(report.matches[0].masked, canary);
  assert.equal(JSON.stringify(report).includes(canary), false);
  // Reveal: raw is readable in memory but dropped by spread (what the popup stores/exports).
  assert.equal(report.matches[0].raw, canary);
  assert.equal(JSON.stringify({ ...report.matches[0], source: "x" }).includes(canary), false);
});

test("comment classification identifies approved informational tags", () => {
  assert.deepEqual(classifyComment("TODO: check endpoint"), ["todo"]);
  assert.deepEqual(classifyComment("FIXME: staging URL https://example.test/x"), ["fixme", "url", "debug"]);
  assert.deepEqual(classifyComment("/internal/debug"), ["path", "debug"]);
  assert.deepEqual(classifyComment('api_key = "abcdefghijklmnop"'), ["credential-like"]);
});

test("source map bodies are recognized only on HTTP 200 JSON maps", () => {
  assert.equal(isSourceMapBody(200, '{"version":3,"sources":["a.js"],"mappings":"AAAA"}'), true);
  assert.equal(isSourceMapBody(200, ")]}'\n{\"version\":3}"), true);
  assert.equal(isSourceMapBody(404, '{"version":3}'), false);
  assert.equal(isSourceMapBody(200, "<!doctype html><title>Not found</title>"), false);
});

test("JWTs are reported in masked form with a per-file match cap", () => {
  const jwt = "eyJabcdefghijk.abcdefghijk.abcdefghijk";
  const source = Array(51).fill(jwt).join("\n");
  const report = findSecretIndicators(source);
  assert.equal(report.matches.length, 50);
  assert.equal(report.truncated, true);
  assert.equal(report.matches[0].type, "JWT-like token");
  assert.equal(report.matches[0].masked, "eyJa…hijk");
  assert.equal(JSON.stringify(report).includes(jwt), false);
});

test("archive lookup scopes to the current path and omits query values", () => {
  const search = archiveSearchUrl("https://example.test/account?token=private#section");
  assert.equal(search.searchParams.get("url"), "https://example.test/account*");
  assert.equal(search.searchParams.has("token"), false);
});

test("archive snapshot builder validates timestamps and sanitizes URLs", () => {
  assert.equal(
    archiveSnapshotUrl("20240102030405", "https://example.test/page?api_key=private"),
    "https://web.archive.org/web/20240102030405id_/https://example.test/page",
  );
  assert.throws(() => archiveSnapshotUrl("bad", "https://example.test/"), TypeError);
});

test("pathTemplate keeps readable slugs but templates ids and tokens", () => {
  assert.equal(pathTemplate("https://x.test/blog/my-very-long-article-slug-about-things"), "/blog/my-very-long-article-slug-about-things");
  assert.equal(pathTemplate("https://x.test/u/550e8400-e29b-41d4-a716-446655440000/f/aB3dE5fG7hJ9kL1mN3pQ5rS7"), "/u/{id}/f/{token}");
});

test("SSR comment markers are noise, developer comments are not", () => {
  for (const noise of ["", "  ", "$", "/$", "$?", "$!"]) assert.equal(isNoiseComment(noise), true, JSON.stringify(noise));
  for (const real of ["TODO: remove", "/api/v0/legacy", "debug creds"]) assert.equal(isNoiseComment(real), false, real);
});

test("bare /api prefixes are not reported as endpoints", () => {
  const r = extractJsEndpoints('const a="/api"; const b="/api/"; fetch("/api/users");', "https://x.test/");
  assert.deepEqual(r.endpoints.map((e) => e.url), ["https://x.test/api/users"]);
});

test("header audit grades CSP, HSTS, framing, disclosure", () => {
  const weak = auditSecurityHeaders("https:", [
    ["content-security-policy", "default-src 'self'; script-src 'self' 'unsafe-inline' https:"],
    ["strict-transport-security", "max-age=86400"],
    ["x-frame-options", "ALLOW-FROM https://a.test"],
    ["server", "nginx/1.18.0"], ["x-powered-by", "Express"],
    ["referrer-policy", "unsafe-url"],
  ]);
  const by = Object.fromEntries(weak.checks.map((c) => [c.name, c]));
  assert.equal(by["Content-Security-Policy"].status, "weak");
  assert.match(by["Content-Security-Policy"].note, /'unsafe-inline'.*https: in script-src.*no object-src.*no base-uri/);
  assert.equal(by["Strict-Transport-Security"].status, "weak");
  assert.match(by["Strict-Transport-Security"].note, /under 6 months.*no includeSubDomains/);
  assert.equal(by["Clickjacking protection"].status, "missing");
  assert.equal(by["Referrer-Policy"].status, "weak");
  assert.deepEqual(weak.disclosures.map((d) => [d.name, d.versioned]), [["server", true], ["x-powered-by", false]]);
  const strong = auditSecurityHeaders("https:", [
    ["content-security-policy", "default-src 'none'; script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"],
    ["strict-transport-security", "max-age=63072000; includeSubDomains; preload"],
    ["x-content-type-options", "nosniff"], ["referrer-policy", "strict-origin-when-cross-origin"],
  ]);
  const sb = Object.fromEntries(strong.checks.map((c) => [c.name, c.status]));
  assert.equal(sb["Content-Security-Policy"], "present");
  assert.equal(sb["Strict-Transport-Security"], "present");
  assert.equal(sb["Clickjacking protection"], "present");
  assert.equal(auditSecurityHeaders("http:", []).checks.find((c) => c.name === "Strict-Transport-Security").status, "not applicable");
});

test("archive search covers the whole host and rows are grouped for hunting", () => {
  const u = archiveHostSearchUrl("https://www.x.test/a/b?token=secret#f");
  assert.equal(u.searchParams.get("url"), "www.x.test/*");
  assert.equal(u.href.includes("secret"), false);
  const g = classifyArchiveRows([
    ["original", "timestamp", "statuscode", "mimetype"],
    ["https://www.x.test/logo.png", "20200101000000", "200", "image/png"],
    ["https://www.x.test/backup/db.sql", "20190101000000", "200", "text/plain"],
    ["https://www.x.test/admin/login?next=/x&token=abc", "20210101000000", "200", "text/html"],
    ["http://www.x.test/admin/login?next=/x&token=abc", "20210101000000", "200", "text/html"],
    ["https://www.x.test/api/v1/users.json", "20220101000000", "200", "application/json"],
    ["garbage", "x"],
  ]);
  assert.equal(g.total, 3);
  assert.deepEqual(g.years, [["2019", 1], ["2021", 2], ["2022", 1]]);
  assert.deepEqual(g.interestingFiles.map((x) => new URL(x.url).pathname), ["/api/v1/users.json", "/backup/db.sql"]);
  assert.deepEqual(g.sensitivePaths.map((x) => new URL(x.url).pathname), ["/admin/login", "/api/v1/users.json", "/backup/db.sql"]);
  assert.deepEqual(g.parameterNames, ["next", "token"]);
  assert.equal(JSON.stringify(g).includes("abc"), false);
});

test("findings are severity-ordered and conservative", () => {
  const f = buildFindings({
    headers: auditSecurityHeaders("https:", [["server", "Apache/2.4.49"]]),
    cookies: [{ name: "sessionid", domain: "x.test", path: "/", flags: ["Session-like cookie lacks HttpOnly"] }],
    corsResults: [{ verdict: "credentials-with-reflection", url: "https://x.test/api/me" }],
    reflections: [{ param: "q", context: "script", rank: "high", tag: "script" }],
    sourceMaps: [{ url: "https://x.test/app.js.map", check: "EXPOSED" }],
    technologies: [{ name: "jQuery", version: "3.4.1", evidence: ["script filename"] }],
    inventory: { forms: [{ method: "POST", action: "https://x.test/login", fields: [{ name: "user" }, { name: "password" }] }], s3References: [], mixedContent: [] },
  });
  assert.equal(f[0].severity, "high");
  assert.equal(f[0].area, "CORS");
  const titles = f.map((x) => `${x.severity}:${x.title}`);
  assert.ok(titles.includes("medium:Cookie sessionid · Session-like cookie lacks HttpOnly"));
  assert.ok(titles.includes('medium:Parameter "q" reflected in script'));
  assert.ok(titles.includes("low:Source map exposed"));
  assert.ok(titles.includes("low:Version disclosure in server"));
  assert.ok(titles.includes("low:jQuery 3.4.1 (known XSS CVEs before 3.5.0)"));
  assert.ok(titles.includes("low:POST form without a CSRF-looking field"));
  assert.ok(titles.includes("info:Content-Security-Policy: missing"));
  const order = f.map((x) => ({ high: 0, medium: 1, low: 2, info: 3 })[x.severity]);
  assert.deepEqual(order, [...order].sort((a, b) => a - b));
});

const fake = (prefix, n, chars = "a1B2c3D4e5F6g7H8i9J0") => prefix.join("") + chars.repeat(20).slice(0, n);

test("known key formats are recognised whatever the variable is called (tokens assembled here: none is real)", () => {
  const samples = {
    "Google API key": fake(["AI", "za"], 35), "GitHub token pattern": fake(["github", "_pat_"], 60), "GitLab access token": fake(["glp", "at-"], 20),
    "Slack token": fake(["xo", "xb-"], 40), "Stripe live secret key": fake(["sk", "_live_"], 24), "Sentry auth token": fake(["sntr", "ys_"], 50),
    "AI provider API key": fake(["sk-", "ant-"], 50), "npm access token": fake(["np", "m_"], 36), "Mapbox secret token": `${fake(["sk", ".eyJ"], 20)}.${fake([], 20)}`,
    "SendGrid API key": `${fake(["S", "G."], 22)}.${fake([], 43)}`, "Shopify access token": fake(["shp", "at_"], 32, "0123456789abcdef"),
  };
  for (const [type, value] of Object.entries(samples)) {
    const { matches } = findSecretIndicators(`q("${value}")`);
    assert.deepEqual(matches.map((m) => m.type), [type], type);
    assert.equal(matches[0].raw, value);
    assert.equal(JSON.stringify(matches).includes(value), false);
  }
});

test("a specific key format is not reported again as a generic assignment", () => {
  const { matches } = findSecretIndicators(`apiKey: "${fake(["sk", "_live_"], 24)}", secret: "correct-horse-battery"`);
  assert.deepEqual(matches.map((m) => m.type), ["Stripe live secret key", "Hardcoded credential-like assignment"]);
});

test("ordinary code is not reported as a secret or a reference", () => {
  const source = `const a="sk-button-primary"; const v="10.2.14"; const h="https://www.example.com/test"; const c="risk_live_dashboard"; x("npm_config_registry")`;
  assert.deepEqual(findSecretIndicators(source).matches, []);
  assert.deepEqual(findReferences(source), []);
});

test("references are listed separately from secrets", () => {
  const source = `a="http://10.0.4.12:8080/x"; b="https://jira.acme.internal/y"; c="https://api-staging.example.com/v1"; d="https://demo.firebaseio.com"`;
  assert.deepEqual(findReferences(source).map((r) => r.type).sort(), ["Firebase project", "Internal address", "Internal address", "Non-production host"]);
  assert.deepEqual(findSecretIndicators(source).matches, []);
});

test("endpoints cover common call styles, with method and template parameters", () => {
  const source = "fetch(`/api/users/${id}/orders`);$.ajax({url:\"/account/export\"});x.open('POST','/account/delete');http.put('/account/settings');"
    + "r={path:'/admin/users'};new WebSocket('wss://ws.example.com/live');fetch(base+'/internal/users');u='https://api.example.com/users';f=`${host}/billing/plans`";
  const found = Object.fromEntries(extractJsEndpoints(source, "https://www.example.com/").endpoints.map((e) => [e.url, e]));
  assert.deepEqual(Object.keys(found).sort(), [
    "https://api.example.com/users", "https://www.example.com/account/delete", "https://www.example.com/account/export", "https://www.example.com/account/settings",
    "https://www.example.com/admin/users", "https://www.example.com/api/users/{id}/orders", "https://www.example.com/billing/plans",
    "https://www.example.com/internal/users", "wss://ws.example.com/live"]);
  assert.equal(found["https://www.example.com/account/delete"].method, "POST");
  assert.equal(found["https://www.example.com/account/settings"].method, "PUT");
  assert.equal(found["https://www.example.com/admin/users"].kind, "sensitive route");
});

test("assets, other companies' links, MIME types and tiny strings are not endpoints", () => {
  const source = `a="/img/logo.svg";b="https://www.w3.org/2000/svg";c="text/html";d="/g";e="//";f="/>";g="/static/app.css";h="https://react.dev/errors/418";m.get("name")`;
  assert.deepEqual(extractJsEndpoints(source, "https://www.example.com/").endpoints, []);
});

test("scanning a large minified bundle stays fast", () => {
  const chunk = `function a(e,t){return e?"/x/"+t:{"k":'v',path:"/users/list"}}var b="${"Zm9v".repeat(40)}",c=\`t\${a}\`;`;
  const source = chunk.repeat(Math.ceil(5_000_000 / chunk.length));
  const start = performance.now();
  findSecretIndicators(source);
  findReferences(source);
  extractJsEndpoints(source, "https://www.example.com/", 500);
  const took = performance.now() - start;
  assert.ok(took < 5000, `${Math.round(took)} ms for 5 MB`);
});

test("the same secret in several places is one finding with every location", () => {
  const indicator = (source) => ({ type: "Slack token", confidence: "high", masked: "xoxb…1234", source, line: 1, column: 2 });
  const findings = buildFindings({
    indicators: [indicator("a.js"), indicator("b.js")],
    annotations: { comments: [{ text: "x", tags: ["credential-like"], secret: { type: "Slack token", confidence: "high", masked: "xoxb…1234" } }] },
  });
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].locations, ["a.js:1:2", "b.js:1:2", "HTML comment"]);
});

test("exports keep our own wording and flags, and still redact secrets", () => {
  const [finding] = buildFindings({ cookies: [{ name: "sessionid", domain: "x.test", path: "/", flags: ["Session-like cookie lacks HttpOnly"] }] });
  assert.equal(sanitizeExportData(finding).title, "Cookie sessionid · Session-like cookie lacks HttpOnly");
  assert.deepEqual(sanitizeExportData({ session: true, secure: false }), { session: true, secure: false });
  assert.equal(sanitizeExportData("password: hunter2"), "password: [REDACTED]");
});

test("the code viewer masks keys but leaves ordinary code readable, with the same line numbers", () => {
  const key = `${"glpat"}-viewerCanary1234567890`;
  const code = `const session = await getSession(req);\ntype A = { token: string };\nconst pem = \`-----BEGIN PRIVATE KEY-----\nabc\ndef\n-----END PRIVATE KEY-----\`;\nx("${key}"); password = "hunter2hunter2";`;
  const masked = maskSecrets(code);
  assert.match(masked, /const session = await getSession\(req\);\ntype A = \{ token: string \};/);
  assert.doesNotMatch(masked, /viewerCanary|hunter2|\nabc/);
  assert.equal(masked.split("\n").length, code.split("\n").length);
});
