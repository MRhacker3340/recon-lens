#!/usr/bin/env python3
"""Deliberately vulnerable lab for testing the Recon Lens extension.

Run:  python3 testlab/lab.py            (site :8098, "cdn" :8099, all interfaces)
      python3 testlab/lab.py --local    (127.0.0.1 only)
Open: http://<this-box>:8098/   (index lists every page + what the extension should report)

All "secrets" here are fake (AWS's documented example key, made-up tokens). Stop it with Ctrl+C when done:
it intentionally reflects input and has permissive CORS.
"""
import base64, html, json, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SITE_PORT, CDN_PORT = 8098, 8099
FAKE_GH = "ghp_" + "Lab0FakeToken0For0Extension0Tests0" + "1234"
FAKE_AWS = "AKIAIOSFODNN7EXAMPLE"  # AWS's documented example key
FAKE_SLACK = "xo" + "xb-000000000000-" + "LabFakeSlackToken0Removed0Script"
FAKE_GITLAB = "glpat" + "-LabOnlyInOriginalSource1"
FAKE_VENDOR = "glpat" + "-LabVendorFileMustBeSkipped"
FAKE_PASSWORD = "Sup3rS3cretLabPassw0rd!"


def b64url(obj):
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()


JWT_NONE = f'{b64url({"alg": "none", "typ": "JWT"})}.{b64url({"sub": "42", "role": "admin", "tenant": "lab", "exp": 1600000000})}.c2lnbmF0dXJlLWxhYg'
JWT_HS = f'{b64url({"alg": "HS256", "kid": "lab-key-1"})}.{b64url({"sub": "7", "scope": "read write"})}.bGFiLXNpZ25hdHVyZS12YWx1ZQ'

CSS = "body{font:14px system-ui;margin:2rem;max-width:980px}code{background:#eee;padding:1px 4px}td,th{border:1px solid #ccc;padding:4px 8px;vertical-align:top}table{border-collapse:collapse}"


def expect_table(rows):
    body = "".join(f"<tr><td><b>{html.escape(a)}</b></td><td>{html.escape(b)}</td></tr>" for a, b in rows)
    return f"<h3>What the extension should report on this page</h3><table><tr><th>Feature</th><th>Expected</th></tr>{body}</table>"


def page(title, body, head=""):
    return f"<!doctype html><html><head><meta charset=utf-8><title>{html.escape(title)}</title><style>{CSS}</style>{head}</head><body>{body}</body></html>"


INDEX = [
    ("/shop?id=1001&userId=42&q=labmarker&country_code=IN&access_token=lab-should-be-redacted",
     "Main vulnerable page: inventory, reflections, comments, hidden inputs, JS review, tech, cookies, headers (missing), DevTools API calls"),
    ("/secure", "Hardened page: all security headers present, Secure-less cookie warnings absent (contrast for the header check)"),
    ("/redirect", "302 -> /shop (header check should say the page redirects, not crash)"),
    ("/nohead", "HEAD returns 405 (header check should fall back to GET)"),
    ("/api/users/42", "CORS probe target: reflects any Origin + Allow-Credentials true (credentials-with-reflection)"),
    ("/api/public", "CORS probe target: Access-Control-Allow-Origin: *  (wildcard)"),
    ("/api/strict", "CORS probe target: fixed allowlist only"),
]


# Machine-readable expectations for tests/e2e.mjs: [step, element id, regex that MUST match].
E2E_EXPECT = [
    ("scan", "findings", r"HIGH.*JWT with alg:none"),
    ("scan", "findings", r"HIGH.*GitHub token pattern"),
    ("scan", "findings", r"HIGH\s+Slack token\s.*removed\.js"),
    ("scan", "findings", r"GitHub token pattern(?=(?:(?!HIGH|MEDIUM).)*app\.js)(?=(?:(?!HIGH|MEDIUM).)*removed\.js)"),  # one card, both files
    ("scan", "findings", r"MEDIUM\s+AWS access key ID pattern(?:(?!MEDIUM).)*HTML comment"),
    ("scan", "findings", r"localStorage: lab\.auth_token"),
    ("scan", "findings", r"INFO\s+Internal address.*jira\.lab\.internal"),
    ("scan", "scripts-results", r"★ http://127\.0\.0\.1:8098/admin/users"),
    ("scan", "scripts-results", r"PUT http://127\.0\.0\.1:8098/account/settings"),
    ("scan", "scripts-results", r"/api/v3/teams/\{id\}/members"),
    ("scan", "findings", r'MEDIUM.*Parameter "q" reflected in (?:script|attr:onmouseover)'),
    ("scan", "findings", r"LOW.*Message listener without a nearby origin-check reference \(candidate\)"),
    ("scan", "findings", r"MEDIUM.*Cookie sessionid · Session-like cookie lacks HttpOnly"),
    ("scan", "findings", r"INFO.*Cookie lang · SameSite is missing or unspecified"),
    ("scan", "findings", r"LOW.*Source map exposed"),
    ("scan", "findings", r"INFO.*Content-Security-Policy: missing"),
    ("scan", "findings", r"INFO.*S3 bucket referenced"),
    ("scan", "findings", r"INFO.*Angular 16\.2\.1"),
    ("scan", "findings", r"INFO.*WordPress 6\.4\.2"),
    ("scan", "inventory-results", r"user_id = 42"),
    ("scan", "scripts-results", r"127\.0\.0\.1:8098/api/v2/orders"),
    ("scan", "scripts-results", r"query GetUser"),
    ("scan", "headers-results", r"X-Content-Type-Options · missing"),
    ("access", "access-results", r"B CAN READ A's DATA · http://127\.0\.0\.1:8098/idor/orders/1001 · B got 4 of 4"),
    ("access", "access-results", r"B CAN READ A's DATA · http://127\.0\.0\.1:8098/idor/bearer/1001"),
    ("access", "access-results", r"public · http://127\.0\.0\.1:8098/idor/public"),
    ("access", "access-results", r"B gets different data · http://127\.0\.0\.1:8098/idor/me"),
    ("access", "access-results", r"blocked · http://127\.0\.0\.1:8098/idor/safe/1001 · B got HTTP 403"),
    ("access", "findings", r"HIGH\s+Account B can read account A's data"),
    ("access", "access-results", r"B CAN READ A's DATA · http://127\.0\.0\.1:8099/team/1001"),
    ("access", "same-account", r"still account A"),
    ("access", "unproven", r"could not confirm"),
    ("dom", "findings", r"MEDIUM\s+\?name reaches innerHTML"),
    ("dom", "findings", r"MEDIUM\s+\?item is put into a fetch path"),
    ("dom", "findings", r"MEDIUM\s+Message listener without an origin check"),
    ("dom", "findings", r"LOW\s+Login link without state"),
    ("dom", "findings", r"LOW\s+\?back reaches link href"),
    ("dom", "findings", r"\?next reaches page address"),
    ("scan", "findings", r"HIGH\s+GitLab access token(?:(?!HIGH|MEDIUM).)*src/secret-admin\.ts \(app\.js\.map\):3:\d+"),
    ("scan", "scripts-results", r"/api/internal/impersonate"),
    ("scan", "source-results", r"src/secret-admin\.ts"),
    ("dom", "findings", r"\?name reaches innerHTML(?:(?!MEDIUM|HIGH).)*CSP: does not stop inline script"),
    ("next", "findings", r"jquery 1\.8\.0: \d+ known issue"),
    ("next", "findings", r"page\(s\) in the site's own page list.*/admin/reports"),
    ("next", "findings", r"server action\(s\) in the code.*deleteUser"),
    ("next", "findings", r'Parameter "q" reflected in attr:onmouseover.*CSP: blocks inline script'),
    ("next", "scripts-results", r"/team/billing"),
    ("chars", "chars-results", r"CAN BREAK OUT · raw · page text"),
    ("chars", "chars-results", r"CAN BREAK OUT · hand · onmouseover code in ' · ' encoded"),
    ("chars", "chars-results", r"no break-out seen · enc · page text · ' encoded"),
    ("chars", "chars-results", r"waf · not tested: the site answered HTTP 403"),
    ("chars", "chars-results", r'no break-out seen · js · script text in " · .*" escaped'),
    ("chars", "findings", r'MEDIUM\s+Parameter "raw" can break out of page text.*CSP: none'),
    ("cors", "findings", r"HIGH.*Arbitrary origin reflected with credentials"),
    ("secure", "headers-results", r"Clickjacking protection · present"),
    ("redirect", "target-host", r"127\.0\.0\.1:8098/shop"),  # the tab follows the 302; the panel must follow too
    ("archive", "archive-status", r"No archived URLs|archive\.org returned|busy|did not answer|Could not reach"),
]
# Text that must NEVER appear anywhere in the panel or export (raw secrets / cookie values).
E2E_FORBIDDEN = [FAKE_GITLAB, FAKE_VENDOR, "lab-token-of-", "a-session-value", "1 Lab Street", FAKE_PASSWORD, FAKE_GH, FAKE_AWS, FAKE_SLACK, JWT_HS, "lab-session-abc123", "lab-client-secret-0123456789", "csrf-lab-9f8e7d6c5b4a"]


class Site(BaseHTTPRequestHandler):
    server_version = "LabServer/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("[site] %s %s\n" % (self.address_string(), fmt % args))

    def cdn(self):
        host = (self.headers.get("Host") or "127.0.0.1").rsplit(":", 1)[0]
        return f"http://{host}:{CDN_PORT}"

    def send(self, code, body, ctype="text/html; charset=utf-8", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def cors_headers(self, mode):
        origin = self.headers.get("Origin")
        if mode == "reflect" and origin:
            return [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true"), ("Vary", "Origin")]
        if mode == "wildcard":
            return [("Access-Control-Allow-Origin", "*")]
        if mode == "strict":
            return [("Access-Control-Allow-Origin", "https://app.trusted-lab.example")]
        return []

    def do_HEAD(self):
        if urlparse(self.path).path == "/nohead":
            return self.send(405, "HEAD not allowed", "text/plain")
        self.do_GET()

    def do_OPTIONS(self):
        self.send(204, b"", headers=self.cors_headers("reflect") + [("Access-Control-Allow-Headers", "Authorization, Content-Type"),
                                                                    ("Access-Control-Allow-Methods", "GET, POST")])

    def do_POST(self):
        path = urlparse(self.path).path
        length = min(int(self.headers.get("Content-Length") or 0), 65536)
        self.rfile.read(length)
        if path.startswith("/api/"):
            return self.send(201, json.dumps({"ok": True, "order": 555}), "application/json", self.cors_headers("reflect"))
        if path == "/login":
            return self.send(302, "", headers=[("Location", "/shop?id=1001")])
        self.send(404, "not found", "text/plain")

    def do_GET(self):
        url = urlparse(self.path)
        q = parse_qs(url.query)
        path = url.path
        if path == "/":
            items = "".join(f'<li><a href="{html.escape(p)}">{html.escape(p)}</a> — {html.escape(d)}</li>' for p, d in INDEX)
            return self.send(200, page("Extension test lab", f"<h1>Page Inspector test lab</h1><p>Fake data only. Stop the server when done.</p><ul>{items}</ul>"
                                       f"<p>Second origin (\"CDN\"): <code>{self.cdn()}</code> serves the external scripts and source maps.</p>"))
        if path == "/shop":
            return self.shop(q)
        if path == "/secure":
            return self.send(200, page("Secure page", "<h1>Hardened page</h1>" + expect_table([
                ("Security headers", "CSP present, X-Content-Type-Options present, Clickjacking protection present (XFO + frame-ancestors); HSTS 'not applicable' on http"),
                ("Cookie flags", "lab_pref: HttpOnly + SameSite=Strict, no session-like warning (Secure is n/a on http)")])),
                headers=[("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"), ("X-Frame-Options", "DENY"),
                         ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
                         ("Set-Cookie", "lab_pref=dark; Path=/secure; HttpOnly; SameSite=Strict")])
        if path == "/redirect":
            return self.send(302, "", headers=[("Location", "/shop?id=1001")])
        if path == "/nohead":
            return self.send(200, page("No HEAD", "<h1>GET works, HEAD returns 405</h1>" + expect_table([
                ("Security headers", "Falls back to one GET; reports the missing headers instead of an error")])))
        if path == "/two":
            return self.two_accounts()
        if path in ("/as/a", "/as/a2", "/as/b"):  # a2 = still account A, but with a fresh session and token
            return self.send(302, "", headers=[("Set-Cookie", f"lab_session={path[4:]}-session-value; Path=/; HttpOnly"), ("Location", "/two")])
        if path.startswith("/idor/"):
            return self.idor(path)
        if path == "/dom":
            return self.send(200, page("DOM page", DOM_PAGE), headers=[("Content-Security-Policy", "script-src 'unsafe-inline' 'self'; object-src 'none'")])
        if path == "/next":
            attr = html.escape((q.get("q") or [""])[0])
            return self.send(200, page("Next page", NEXT_PAGE.replace("@Q@", attr).replace("@CDN@", self.cdn())), headers=[("Content-Security-Policy", f"script-src 'nonce-lab' {self.cdn()}")])
        if path == "/chars":
            one = lambda name: (q.get(name) or [""])[0]
            if "<" in one("waf"):
                return self.send(403, "<h1>Blocked</h1>")
            js = one("js").replace("\\", "\\\\").replace('"', '\\"').replace("<", "\\u003c")
            return self.send(200, page("Characters", f'<p>{one("raw")}</p><p>{html.escape(one("enc"))}</p><script>var js = "{js}";</script><a href="#" onmouseover="t(\'{html.escape(one("hand"))}\')">x</a>'))
        if path.startswith("/api/"):
            return self.api(path)
        if path == "/expected.json":
            return self.send(200, json.dumps({"expect": E2E_EXPECT, "forbidden": E2E_FORBIDDEN}), "application/json")
        if path == "/favicon.ico":
            return self.send(404, b"", "text/plain")
        self.send(404, "not found", "text/plain")

    def two_accounts(self):
        cookie = self.headers.get("Cookie") or ""
        me = "b" if "lab_session=b" in cookie else "a"
        token = me + ("2" if "lab_session=a2" in cookie else "")
        return self.send(200, page("Two accounts", f"<h1>Logged in as {me}</h1><script>const me = '{me}', token = '{token}', cdn = '{self.cdn()}';" + TWO_JS + "</script>"))

    def idor(self, path):
        """One endpoint per outcome; `me` comes from the cookie, or the bearer token for /idor/bearer/*."""
        cookie = self.headers.get("Cookie") or ""
        me = "a" if "lab_session=a" in cookie else "b" if "lab_session=b" in cookie else ""
        bearer = (self.headers.get("Authorization") or "").removeprefix("Bearer lab-token-of-")
        private = {"id": 1001, "owner": "a", "email": "a@lab.test", "address": "1 Lab Street"}
        if path == "/idor/public":
            return self.json_reply(200, {"plan": "free", "price": 9, "currency": "EUR"})
        if path.startswith("/idor/bearer/"):
            return self.json_reply(200, private) if bearer[:1] in ("a", "b") else self.json_reply(401, {"error": "login"})
        if not me:
            return self.json_reply(401, {"error": "login"})
        if path == "/idor/me":
            return self.json_reply(200, {"id": me, "email": f"{me}@lab.test", "name": f"User {me}", "token_count": len(me) * (3 if me == "a" else 7)})
        if path == "/idor/safe/1001":
            return self.json_reply(200, private) if me == "a" else self.json_reply(403, {"error": "forbidden"})
        if path == "/idor/orders/1001":  # the bug: no owner check
            return self.json_reply(200, private)
        if path == "/idor/logout":
            Site.logouts += 1
            return self.json_reply(200, {"bye": me, "ok": 1})
        self.json_reply(404, {})

    logouts = 0

    def json_reply(self, code, data):
        return self.send(code, json.dumps(data), "application/json")

    def api(self, path):
        if path == "/api/public":
            return self.send(200, json.dumps({"status": "public"}), "application/json", self.cors_headers("wildcard"))
        if path == "/api/strict":
            return self.send(200, json.dumps({"status": "strict"}), "application/json", self.cors_headers("strict"))
        parts = path.strip("/").split("/")
        data = {"path": path, "user": {"id": parts[2] if len(parts) > 2 else None, "email": "lab-user@example.test"}}
        return self.send(200, json.dumps(data), "application/json", self.cors_headers("reflect"))

    def shop(self, q):
        marker = (q.get("q") or ["labmarker"])[0]
        cdn = self.cdn()
        # Deliberately unescaped reflections (lab XSS): attribute, event handler, href, inline script, text.
        body = f"""
<!-- TODO: remove the debug endpoint /internal/debug before launch -->
<!-- FIXME: staging admin lives at http://staging.lab.example.test/admin -->
<!-- debug creds for QA: aws_key {FAKE_AWS} -->
<!-- /api/v0/legacy/export still enabled for internal testing -->
<div id="app" ng-version="16.2.1" data-reactroot>
<h1>Lab Shop</h1>
<p>You searched for: {marker}</p>
<form action="/search" method="get"><input name="q" value="{marker}"><input type="hidden" name="page" value="1"><button>Search</button></form>
<a href="/shop?ref={marker}" onmouseover="track('{marker}')">reflected link</a>
<form action="/login" method="post">
  <input name="username" value="labuser"><input type="password" name="password">
  <input type="hidden" name="csrf_token" value="csrf-lab-9f8e7d6c5b4a">
  <input type="hidden" name="user_id" value="42">
  <input type="hidden" name="role" value="customer">
  <input type="hidden" name="return_url" value="/account/orders">
  <button>Login</button>
</form>
<h2>Links</h2>
<ul>
<li><a href="/account/orders?orderId=7781&amp;userId=42">my orders</a></li>
<li><a href="/invoice/download?invoice_id=INV-2024-0042&amp;format=pdf">invoice</a></li>
<li><a href="/reset?email=lab-user@example.test&amp;token=reset-lab-token-123">reset link (token redacted)</a></li>
<li><a href="https://lab-test-assets.s3.us-east-1.amazonaws.com/img/banner.png">S3 banner (passive only, never probed)</a></li>
<li><a href="http://insecure.lab.example.test/promo">plain-http promo link</a></li>
<li><a href="/redirect">redirecting page</a> · <a href="/secure">secure page</a> · <a href="/nohead">no-HEAD page</a></li>
</ul>
</div>
<script>
  var searchTerm = "{marker}";
  window.__LAB_CONFIG__ = {{ apiBase: "/api/v1", sessionJwt: "{JWT_NONE}", client_secret: "lab-client-secret-0123456789" }};
  localStorage.setItem("lab.auth_token", "{JWT_HS}");
  localStorage.setItem("theme", "dark");
  // loaded, then removed from the page: only the browser's resource list still knows it
  const lazy = document.createElement("script"); lazy.src = "/static/removed.js"; lazy.onload = () => lazy.remove(); document.head.append(lazy);
  function track(x) {{ console.log("track", x); }}
</script>
<script src="{cdn}/static/jquery-3.5.1.min.js"></script>
<script src="{cdn}/_next/static/chunks/app.js"></script>
<script src="{cdn}/static/vendor.js"></script>
<script src="/static/api-calls.js"></script>
"""
        body += expect_table([
            ("Page inventory", "Links incl. orderId/userId/invoice_id visible, token/access_token REDACTED; forms /search (GET) + /login (POST); "
                               "S3 reference listed (not probed); hosts grouped (this origin + :8099 third-party)"),
            ("Parameter names / Copy", "id, userId, q, country_code, access_token, orderId, invoice_id, format, email, token, ref, page, username, password, csrf_token, user_id, role, return_url"),
            ("Hidden inputs", "page=1, user_id=42, role=customer, return_url=/account/orders shown; csrf_token MASKED with Reveal"),
            ("Reflections", "q value 'labmarker' found in: text, attr:value (input), url (href), attr:onmouseover (HIGH), script (HIGH)"),
            ("HTML comments", "4 comments tagged: todo+debug | fixme+url+debug | credential-like+debug (AWS key masked, Reveal) | path+debug"),
            ("Security headers", "CSP / X-Content-Type-Options / Clickjacking MISSING; HSTS not applicable (http)"),
            ("Cookie flags", "sessionid without HttpOnly (session-like warning), lang has no SameSite. tracking_id (SameSite=None without Secure) is REJECTED by Chrome itself, so it never appears"),
            ("JS indicators", "Inline: JWT-like (Reveal + Decode: alg-none, expired, privileged-claim), credential-like client_secret. "
                              "app.js JWT decode: symmetric-alg, no-exp, kid-present, privileged-claim. "
                              "app.js: GitHub token pattern, AWS key, password assignment, JWT (HS256 + kid). Endpoints on THIS origin (:8098, not the :8099 CDN): /api/v1, /api/v1/users/, /api/v2/orders, /graphql; ops query GetUser + mutation UpdateProfile. "
                              "Hints: postMessage listener w/o origin check, innerHTML, eval, document.write, location"),
            ("Source maps", "app.js.map referenced -> EXPOSED; vendor.js.map referenced -> not exposed (HTTP 404)"),
            ("Technology", "Angular 16.2.1, jQuery 3.5.1, Next.js, React, WordPress 6.4.2"),
            ("CORS probe", "Pick an endpoint: /api/users/42 = reflection (+credentials); /api/public = wildcard; /api/strict = fixed allowlist"),
            ("DevTools panel", "Record + reload: GET /api/users/{id}, GET /api/users/{id}/orders (IDOR candidates), POST /api/orders (params qty, item.sku; "
                               "password + Authorization never shown), GET /api/session/{token}"),
            ("Archive", "No snapshots (lab host is not archived) - should say so cleanly"),
        ])
        cookies = [("Set-Cookie", "sessionid=lab-session-abc123; Path=/"),
                   ("Set-Cookie", "tracking_id=trk-555; Path=/; SameSite=None"),
                   ("Set-Cookie", "lang=en; Path=/")]
        head = '<meta name="generator" content="WordPress 6.4.2">'
        return self.send(200, page("Lab Shop", body, head), headers=cookies)


API_CALLS_JS = f"""
// Real requests for the DevTools capture panel.
(async () => {{
  const auth = {{ Authorization: "Bearer {JWT_HS}" }};
  await fetch("/api/users/42", {{ headers: auth }});
  await fetch("/api/users/42/orders?sort=desc&page=2", {{ headers: auth }});
  await fetch("/api/orders", {{ method: "POST", headers: {{ ...auth, "Content-Type": "application/json", "X-Tenant": "lab" }},
    body: JSON.stringify({{ qty: 2, item: {{ sku: "LAB-1", price: 9 }}, password: "{FAKE_PASSWORD}" }}) }});
  await fetch("/api/session/9f1caa7721ff1234567890abcdef1234");
}})();
"""


class Cdn(BaseHTTPRequestHandler):
    server_version = "LabCDN/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("[cdn ] %s %s\n" % (self.address_string(), fmt % args))

    def send(self, code, body, ctype):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_HEAD = None

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Authorization")
        self.end_headers()

    def do_GET(self):
        path = urlparse(self.path).path
        js = "application/javascript"
        if path == "/team/1001":  # cross-origin bearer API with a wildcard CORS answer; no owner check
            known = (self.headers.get("Authorization") or "").startswith("Bearer lab-token-of-")
            return self.send(200 if known else 401, json.dumps({"id": 1001, "owner": "a", "members": 3, "plan": "gold"} if known else {"error": "login"}), "application/json")
        if path == "/static/jquery-3.5.1.min.js":
            return self.send(200, "/*! jQuery v3.5.1 (lab stub) */ window.jQuery = window.$ = function(){ return {}; };", js)
        if path == "/static/jquery-1.8.0.min.js":
            return self.send(200, "/*! jQuery v1.8.0 (lab stub) */ window.jQuery = function(){}; jQuery.fn = { jquery: '1.8.0' };", js)
        if path == "/_next/static/chunks/app.js":
            return self.send(200, APP_JS, js)
        if path == "/_next/static/chunks/app.js.map":
            return self.send(200, json.dumps({"version": 3, "file": "app.js", "sources": ["webpack://lab/./src/secret-admin.ts", "webpack://lab/./node_modules/dep/index.js"],
                                              "sourcesContent": [f"// internal admin routes\nexport const ADMIN = '/internal/admin';\nconst ci = '{FAKE_GITLAB}';\nfetch('/api/internal/impersonate');", f"const x = '{FAKE_VENDOR}';"], "mappings": "AAAA"}),
                             "application/json")
        if path == "/static/vendor.js":
            return self.send(200, "var vendor = 1;\n//# sourceMappingURL=vendor.js.map\n", js)
        self.send(404, "not found", "text/plain")


Cdn.do_HEAD = Cdn.do_GET

APP_JS = f"""
const GITHUB_TOKEN = "{FAKE_GH}";
const awsAccessKey = "{FAKE_AWS}";
var config = {{ password: "{FAKE_PASSWORD}" }};
const serviceJwt = "{JWT_HS}";
async function loadUser(id) {{ return fetch("/api/v1/users/" + id); }}
function orders() {{ return axios.get("/api/v2/orders"); }}
const GET_USER = `query GetUser {{ user(id: 1) {{ id email }} }}`;
const UPDATE = `mutation UpdateProfile {{ updateProfile(name: "x") {{ id }} }}`;
fetch("/graphql", {{ method: "POST", body: JSON.stringify({{ query: GET_USER }}) }});
window.addEventListener("message", (event) => {{
  document.getElementById("app").innerHTML = event.data;   // no origin check
}});
if (location.hash) eval(decodeURIComponent(location.hash.slice(1)));
document.write("<span></span>");
if (window.parent !== window) parent.postMessage("ready", "*");  // only when framed; top-level would wipe #app via the listener
//# sourceMappingURL=app.js.map
"""


REMOVED_JS = f"""
notify("{FAKE_SLACK}"); again("{FAKE_GH}");
const routes = [{{ path: "/admin/users" }}, {{ path: "/billing/plans" }}];
client.put("/account/settings", {{}}); fetch(`/api/v3/teams/${{team}}/members`);
const jira = "https://jira.lab.internal/browse";
"""


TWO_JS = """
// same key for every user + a CSRF token that changes on each load: neither says who is logged in
const extra = { "X-Api-Key": "lab-public-key-for-everyone", "X-CSRF-Token": String(Math.random()) };
fetch(cdn + "/team/1001", { headers: { Authorization: "Bearer lab-token-of-" + token } });
for (const p of ["/idor/public", "/idor/me", "/idor/safe/1001", "/idor/orders/1001"]) fetch(p, { headers: extra });
if (me === "a") fetch("/idor/logout");
const x = new XMLHttpRequest(); x.open("GET", "/idor/bearer/1001"); x.setRequestHeader("Authorization", "Bearer lab-token-of-" + token); x.send();
"""
NEXT_PAGE = """<h1>Next.js page</h1><a href="/x" onmouseover="track('@Q@')">hover</a><script src="@CDN@/static/jquery-1.8.0.min.js"></script><script nonce="lab">
self.__BUILD_MANIFEST = { sortedPages: ["/", "/_app", "/admin/reports", "/users/[id]", "javascript:alert(1)"] };
const chunks = ["static/chunks/app/(shop)/team/billing/page-1a2b3c.js"];
function never(r0) { return (0, r0.createServerReference)("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f", r0.callServer, void 0, r0.findSourceMapURL, "deleteUser"); }
</script>"""
DOM_PAGE = """<h1>DOM page</h1><div id="out"></div><div id="safe"></div><a id="link">continue</a><script>
const q = new URLSearchParams(location.search);
document.getElementById("out").innerHTML = "Hello " + q.get("name");
document.getElementById("safe").textContent = q.get("safe");
document.getElementById("link").setAttribute("href", q.get("back"));
window.onmessage = (e) => { document.title = e.data; };
if (q.get("next") && performance.getEntriesByType("navigation")[0].type === "reload") setTimeout(() => { location = q.get("next"); }, 1500);
fetch("/api/items/" + q.get("item"));
fetch("/api/search?q=" + encodeURIComponent(q.get("term")));
window.addEventListener("message", (e) => { document.getElementById("out").innerHTML = e.data; });
window.addEventListener("message", (e) => { if (e.origin !== location.origin) return; console.log(e.data); });
</script><a href="https://login.lab.test/authorize?client_id=lab&response_type=code&redirect_uri=https://lab.test/cb">Login</a>"""


class SiteWithStatic(Site):
    def do_GET(self):
        if urlparse(self.path).path == "/static/removed.js":
            return self.send(200, REMOVED_JS, "application/javascript")
        if urlparse(self.path).path == "/static/api-calls.js":
            return self.send(200, API_CALLS_JS, "application/javascript")
        super().do_GET()


def main():
    host = "127.0.0.1" if "--local" in sys.argv else "0.0.0.0"
    site = ThreadingHTTPServer((host, SITE_PORT), SiteWithStatic)
    cdn = ThreadingHTTPServer((host, CDN_PORT), Cdn)
    threading.Thread(target=cdn.serve_forever, daemon=True).start()
    print(f"lab site http://{host}:{SITE_PORT}/  cdn http://{host}:{CDN_PORT}/  (Ctrl+C to stop)", flush=True)
    try:
        site.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
