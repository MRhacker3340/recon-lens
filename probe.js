// Character test and Supabase check: pure logic. The requests themselves are sent from probe-ui.js.
import { decodeJwt } from "./analyze.js";

export const TEST_CHARS = ["'", '"', "<", ">"];
export function makeProbe(id) {
  const marks = TEST_CHARS.concat("").map((_, i) => `rl${id}${i}x`);
  return { marks, value: marks.map((mark, i) => mark + (TEST_CHARS[i] ?? "")).join("") };
}

const NAMES = { "'": "apos", '"': "quot", "<": "lt", ">": "gt" };
function howItCameBack(char, text) {
  if (text === char) return "raw";
  if (text === "") return "removed";
  if (/^\\+['"]$/.test(text)) return "escaped";
  const code = char.charCodeAt(0);
  const hex = code.toString(16);
  const encoded = new RegExp(`^(?:&(?:amp;)?(?:${NAMES[char]}|#0*${code}|#x0*${hex});|%(?:25)?${hex}|\\\\u00${hex}|\\\\x${hex})$`, "i");
  return encoded.test(text) ? "encoded" : "changed";
}

// Where in the HTML the value lands, and which characters would break out of there.
export function htmlContext(before) {
  const script = before.toLowerCase().lastIndexOf("<script");
  if (script >= 0 && !/<\/script/i.test(before.slice(script)) && before.indexOf(">", script) > 0) {
    const line = before.slice(before.lastIndexOf("\n") + 1).slice(-2000);
    let quote = "";
    for (let i = 0; i < line.length; i += 1) {
      if (line[i] === "\\") i += 1;
      else if (quote ? line[i] === quote : /["'`]/.test(line[i])) quote = quote ? "" : line[i];
    }
    return { name: quote ? `script text in ${quote}` : "script code", breaks: quote === "`" ? [] : quote ? [quote] : ["any"], orBoth: ["<", ">"] };
  }
  if (before.lastIndexOf("<!--") > before.lastIndexOf("-->")) return { name: "HTML comment", breaks: [">"] };
  const open = before.lastIndexOf("<");
  const tag = before.slice(open);
  if (open >= 0 && /^<[a-z]/i.test(tag)) {
    let quote = "";
    for (const c of tag) {
      if (quote ? c === quote : /["']/.test(c)) quote = quote ? "" : c;
      else if (!quote && c === ">") return { name: "page text", breaks: ["<"] };
    }
    return quote ? { name: `attribute in ${quote}`, breaks: [quote] } : { name: "attribute without quotes", breaks: ["any"] };
  }
  return { name: "page text", breaks: ["<"] };
}

export function analyzeSurvival(body, probe) {
  const lower = body.toLowerCase();
  const hits = [];
  for (let at = lower.indexOf(probe.marks[0]); at >= 0 && hits.length < 50; at = lower.indexOf(probe.marks[0], at + 1)) {
    const chars = {};
    let from = at;
    let complete = true;
    for (const [i, char] of TEST_CHARS.entries()) {
      const start = from + probe.marks[i].length;
      const next = lower.indexOf(probe.marks[i + 1], start);
      if (next < 0 || next - start > 20) { complete = false; break; }
      chars[char] = howItCameBack(char, body.slice(start, next));
      from = next;
    }
    if (!complete) { hits.push({ context: "cut short", chars, breaksOut: false }); continue; }
    const context = htmlContext(body.slice(0, at));
    const raw = (c) => chars[c] === "raw";
    const breaksOut = context.breaks.some((c) => c === "any" || raw(c)) || Boolean(context.orBoth?.every(raw));
    hits.push({ context: context.name, chars, breaksOut });
  }
  return [...new Map(hits.map((hit) => [JSON.stringify(hit), hit])).values()].sort((a, b) => b.breaksOut - a.breaksOut);
}

// ---- Supabase ----
const PROJECT = /https:\/\/([a-z0-9]{20})\.supabase\.(?:co|in)\b/g;

export function findSupabase(source) {
  const out = { projects: [], keys: [], tables: [] };
  for (const [url] of source.matchAll(PROJECT)) if (!out.projects.includes(url)) out.projects.push(url);
  // Only keys meant for browsers. A service_role or sb_secret_ key is reported as a finding and never used.
  for (const [key] of source.matchAll(/\bsb_publishable_[\w-]{20,}|\beyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{10,}/g)) {
    if (out.keys.some((k) => k.key === key)) continue;
    if (key.startsWith("sb_publishable_")) out.keys.push({ key, ref: "" });
    else {
      const payload = decodeJwt(key)?.payload;
      if (payload?.role === "anon" && typeof payload.ref === "string") out.keys.push({ key, ref: payload.ref });
    }
  }
  for (const match of source.matchAll(/(\w*)\s*\.from\(\s*["'`]([A-Za-z_]\w{0,62})["'`]\s*\)/g)) {
    if (/^(?:Array|Buffer|storage|Observable|Uint8Array)$/.test(match[1])) continue;
    if (!out.tables.includes(match[2]) && out.tables.length < 200) out.tables.push(match[2]);
  }
  return out;
}

export function mergeSupabase(into, more) {
  for (const list of ["projects", "tables"]) for (const item of more[list]) if (!into[list].includes(item)) into[list].push(item);
  for (const item of more.keys) if (!into.keys.some((k) => k.key === item.key)) into.keys.push(item);
}

// One project and the key that belongs to it. Never pairs a key with a project it does not name.
export function supabaseTarget(found) {
  for (const project of found?.projects || []) {
    const ref = new URL(project).hostname.split(".")[0];
    const key = found.keys.find((k) => k.ref === ref) || (found.projects.length === 1 ? found.keys.find((k) => !k.ref) : null);
    if (key) return { project, key: key.key, headers: { apikey: key.key, ...(key.ref ? { Authorization: `Bearer ${key.key}` } : {}) } };
  }
  return null;
}

export function classifyTable(status, contentRange) {
  if (status === 200 || status === 206) {
    if (/^\d+-\d+\//.test(contentRange || "")) return { verdict: "open", text: "ROWS VISIBLE WITHOUT LOGIN" };
    if (/^\*\//.test(contentRange || "")) return { verdict: "none", text: "no rows shown (protected by a rule, or empty)" };
    return { verdict: "unknown", text: "answered, but did not say whether there are rows" };
  }
  if (status === 401 || status === 403) return { verdict: "refused", text: `refused (HTTP ${status})` };
  if (status === 404) return { verdict: "missing", text: "not reachable (HTTP 404)" };
  return { verdict: "unknown", text: `not tested (HTTP ${status})` };
}
