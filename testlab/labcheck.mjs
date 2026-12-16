import * as A from "../analyze.js";
const H = process.argv[2] || "127.0.0.1", S = `http://${H}:8098`, C = `http://${H}:8099`;
const get = async (u, o = {}) => { const r = await fetch(u, { redirect: "manual", ...o }); return { r, t: await r.text() }; };
const shopUrl = `${S}/shop?id=1001&userId=42&q=labmarker&country_code=IN&access_token=x`;
const shop = await get(shopUrl);
console.log("sanitize:", A.sanitizeUrl(shopUrl));
console.log("headers:", A.securityHeaderStatus("http:", [...shop.r.headers]).map(h => `${h.name}=${h.status}`).join(", "));
console.log("cookies raw:", shop.r.headers.getSetCookie());
const inline = [...shop.t.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1]).join("\n");
const show = (label, src, base) => {
  const s = A.findSecretIndicators(src);
  console.log(label, "secrets:", s.matches.map(m => `${m.type}[${m.masked}]`).join(" | "));
  const e = A.extractJsEndpoints(src, shopUrl, 100); // popup resolves against the page, not the script host
  console.log(label, "endpoints:", e.endpoints.map(x => x.url).join(" "), "ops:", e.operations.join(","));
  console.log(label, "hints:", A.analyzeClientSideHints(src).map(h => `${h.type}:${h.count}`).join(", "));
  console.log(label, "map:", A.findSourceMapReference(src, base));
  return s;
};
const inl = show("inline", inline, shopUrl);
const jwt = inl.matches.find(m => m.type === "JWT-like token");
console.log("jwt decode:", jwt && A.decodeJwt(jwt.raw)?.flags);
const app = await get(`${C}/_next/static/chunks/app.js`);
const appS = show("app.js", app.t, `${C}/_next/static/chunks/app.js`);
const j2 = appS.matches.find(m => m.type === "JWT-like token"); console.log("app jwt flags:", j2 && A.decodeJwt(j2.raw)?.flags);
show("vendor.js", (await get(`${C}/static/vendor.js`)).t, `${C}/static/vendor.js`);
for (const m of ["app.js.map", "vendor.js.map"]) { const u = m.startsWith("app") ? `${C}/_next/static/chunks/${m}` : `${C}/static/${m}`; const x = await get(u); console.log(m, "exposed:", A.isSourceMapBody(x.r.status, x.t.slice(0, 2048))); }
console.log("tech:", A.detectTechnologies({ generators: ["WordPress 6.4.2"], scripts: [`${C}/static/jquery-3.5.1.min.js`, `${C}/_next/static/chunks/app.js`], markers: ["ng-version=16.2.1", "data-reactroot"] }).map(t => `${t.name} ${t.version}`).join(", "));
console.log("comments:", [...shop.t.matchAll(/<!--([\s\S]*?)-->/g)].map(m => `${A.classifyComment(m[1]).join("+")}`).join(" | "));
const eo = "chrome-extension://abc";
for (const p of ["/api/users/42", "/api/public", "/api/strict"]) { const x = await get(S + p, { headers: { Origin: eo } }); console.log("cors", p, A.classifyCors(x.r.headers.get("access-control-allow-origin"), x.r.headers.get("access-control-allow-credentials"), eo)); }
console.log("redirect:", (await get(`${S}/redirect`)).r.status, " nohead HEAD:", (await fetch(`${S}/nohead`, { method: "HEAD" })).status);
console.log("templates:", ["/api/users/42", "/api/users/42/orders", "/api/session/9f1caa7721ff1234567890abcdef1234"].map(p => A.pathTemplate(S + p)).join(" "));
console.log("post names:", A.extractPostDataNames('{"qty":2,"item":{"sku":"LAB-1","price":9},"password":"x"}', "application/json"));
console.log("api-calls.js:", (await get(`${S}/static/api-calls.js`)).r.status, " secure headers:", A.securityHeaderStatus("http:", [...(await get(`${S}/secure`)).r.headers]).map(h => h.status).join(","));
