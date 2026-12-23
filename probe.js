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
  if (new RegExp(`^&(?:${NAMES[char]}|#0*${code}|#x0*${hex});$`, "i").test(text)) return "encoded";
  // %27, \\u0027 and &amp;#39; do not turn back into the character inside HTML
  if (new RegExp(`^(?:&amp;(?:${NAMES[char]}|#0*${code}|#x0*${hex});|%(?:25)?${hex}|\\\\u00${hex}|\\\\x${hex})$`, "i").test(text)) return "escaped";
  return "changed";
}

function openQuote(code) {
  let quote = "";
  for (let i = 0; i < code.length; i += 1) {
    if (code[i] === "\\") i += 1;
    else if (quote ? code[i] === quote : /["'`]/.test(code[i])) quote = quote ? "" : code[i];
  }
  return quote;
}
const decodeQuotes = (text) => text.replace(/&(?:quot|#0*34|#x0*22);/gi, '"').replace(/&(?:apos|#0*39|#x0*27);/gi, "'");
const TEMPLATE_NOTE = "inside a template string: not judged, try ${1+1} by hand";

// Where in the HTML the value lands, and which characters would break out of there.
export function htmlContext(before) {
  const place = (name, breaks, more = {}) => ({ name, breaks, decoded: [], note: "", ...more });
  const script = before.toLowerCase().lastIndexOf("<script");
  if (script >= 0 && !/<\/script/i.test(before.slice(script)) && before.indexOf(">", script) > 0) {
    const quote = openQuote(before.slice(before.lastIndexOf("\n") + 1).slice(-2000));
    return place(quote ? `script text in ${quote}` : "script code", quote === "`" ? [] : quote ? [quote] : ["any"], { orBoth: ["<", ">"], note: quote === "`" ? TEMPLATE_NOTE : "" });
  }
  if (before.lastIndexOf("<!--") > before.lastIndexOf("-->")) return place("HTML comment", [">"]);
  const open = before.lastIndexOf("<");
  const tag = before.slice(open);
  if (open < 0 || !/^<[a-z]/i.test(tag)) return place("page text", ["<"]);
  let quote = "";
  let start = 0;
  for (const [i, c] of [...tag].entries()) {
    if (quote ? c === quote : /["']/.test(c)) { quote = quote ? "" : c; start = i; }
    else if (!quote && c === ">") return place("page text", ["<"]);
  }
  if (!quote) return place("attribute without quotes", ["any"]);
  const attribute = tag.slice(0, start).match(/([\w:@.-]+)\s*=\s*$/)?.[1].toLowerCase() || "attribute";
  const value = tag.slice(start + 1);
  if (/^on/.test(attribute)) {
    // The browser decodes &#39; before it runs the handler, so an encoded quote ends the string as well.
    const inner = openQuote(decodeQuotes(value));
    if (!inner) return place(`${attribute} code`, ["any"]);
    return place(`${attribute} code in ${inner}`, inner === "`" ? [quote] : [quote, inner], { decoded: inner === "`" ? [] : [inner], note: inner === "`" ? TEMPLATE_NOTE : "" });
  }
  const url = /^(?:href|src|action|formaction|data|xlink:href)$/.test(attribute) && !value.trim();
  return place(`${attribute} in ${quote}`, [quote], { note: url ? "the value is the whole address: check javascript: by hand" : "" });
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
    if (!complete) { hits.push({ context: "cut short", chars, breaksOut: false, note: "only part of the value came back" }); continue; }
    const context = htmlContext(body.slice(0, at));
    const raw = (c) => chars[c] === "raw";
    const breaksOut = context.breaks.some((c) => c === "any" || raw(c)) || context.decoded.some((c) => chars[c] === "encoded") || Boolean(context.orBoth?.every(raw));
    hits.push({ context: context.name, chars, breaksOut, note: context.note });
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
