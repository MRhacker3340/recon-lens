// Two-account access test: pure logic (no browser APIs), so it can be unit-tested.
import { pathTemplate, sensitiveParameter } from "./analyze.js";

export function parseScope(text) {
  const patterns = [...new Set(String(text).toLowerCase().split(/[\s,]+/).filter(Boolean))];
  for (const pattern of patterns) {
    if (!/^(?:\*\.)?(?:[a-z0-9-]+\.)*[a-z0-9-]+$/.test(pattern) || /^\*\.[a-z0-9-]+$/.test(pattern)) {
      throw new Error(`"${pattern.slice(0, 80)}" is not a host name. Use app.example.com or *.example.com, one per line.`);
    }
  }
  if (!patterns.length) throw new Error("Add at least one host you are allowed to test.");
  return patterns;
}

export function scopeAllows(value, patterns) {
  let host;
  try {
    const url = new URL(value);
    if (!["http:", "https:"].includes(url.protocol)) return false;
    host = url.hostname.toLowerCase();
  } catch {
    return false;
  }
  return patterns.some((p) => (p.startsWith("*.") ? host.endsWith(p.slice(1)) : host === p));
}

// A GET can still change things. These start unticked.
export function looksRisky(value) {
  const url = new URL(value);
  return /(?:log|sign)[-_]?(?:out|off)|delete|remove|destroy|unsubscribe|unlink|revoke|cancel|disable|deactivate|reset|logout|confirm|accept|approve|reject|purchase|checkout|\bpay\b|send|invite/i
    .test(url.pathname + url.search);
}

export const isAuthHeader = (name) => /^(?:authorization|proxy-authorization|cookie|x-api-key|x-csrf-token|x-xsrf-token)$/i.test(name) || sensitiveParameter(name);

// Says who is logged in. API keys are often one public key for everybody, and CSRF tokens change on every load.
export const identifiesUser = (name) => isAuthHeader(name) && !/api[-_]?key|csrf|xsrf/i.test(name);

// B being refused, or getting data of its own, is the proof that the account really changed. Without it every match
// could simply be account A again, so nothing is graded above low.
export function gradeRows(rows) {
  const proven = rows.some((row) => row.verdict === "own" || row.verdict === "blocked");
  return { proven, rows: proven ? rows : rows.map((row) => (row.severity ? { ...row, severity: "low", unproven: true } : row)) };
}

export function hasObjectId(value) {
  const url = new URL(value);
  return /\{(?:id|token)\}/.test(pathTemplate(value))
    || [...url.searchParams].some(([name, v]) => /(?:^|[_-])(?:id|uuid|user|account|org|tenant|customer|email)s?$|[a-z]Id$/i.test(name) && v !== "");
}

const VOLATILE = /(?:time|stamp|date|nonce|csrf|trace|requestid|request_id|expires|_at$|At$)/i;

function leaves(value, path, out) {
  if (value && typeof value === "object") {
    for (const [key, child] of Object.entries(value)) {
      if (!VOLATILE.test(key)) leaves(child, Array.isArray(value) ? `${path}[]` : `${path}.${key}`, out);
    }
  } else if (value !== null && value !== "") out.push(`${path}=${value}`);
  return out;
}

function parts(body) {
  try {
    const json = JSON.parse(body);
    if (json && typeof json === "object") return leaves(json, "", []);
  } catch { /* not JSON */ }
  return String(body).replace(/<(script|style)[\s\S]*?<\/\1>/gi, " ").replace(/<[^>]*>/g, "\n")
    .split(/\n+/).map((line) => line.trim()).filter(Boolean);
}

// How much of A's data is also in the other answer: 1 = all of it.
export function sharedData(a, other) {
  const mine = parts(a);
  const theirs = new Map();
  for (const part of parts(other)) theirs.set(part, (theirs.get(part) || 0) + 1);
  let same = 0;
  for (const part of mine) {
    const left = theirs.get(part) || 0;
    if (left) {
      same += 1;
      theirs.set(part, left - 1);
    }
  }
  return { same, total: mine.length, ratio: mine.length ? same / mine.length : 0 };
}

const ok = (response) => response && response.status >= 200 && response.status < 300;

// verdict: open = B got A's data and a visitor does not; part = some of it; public; own = B got different data; blocked; error
export function classifyAccess(a, b, visitor, url) {
  if (!b || b.error) return { verdict: "error", detail: b?.error || "no answer" };
  if (!ok(b)) return { verdict: "blocked", detail: `B got HTTP ${b.status}` };
  const forB = sharedData(a.body, b.body);
  if (!forB.total) return { verdict: "error", detail: "A's answer had no data to compare" };
  const detail = `B got ${forB.same} of ${forB.total} of A's values`;
  if (forB.ratio < 0.3) return { verdict: "own", detail };
  // A visitor that failed to load is unknown, not "blocked": say so instead of calling the data private.
  const visitorShare = ok(visitor) ? sharedData(a.body, visitor.body).ratio : 0;
  if (visitorShare >= Math.min(0.9, forB.ratio)) return { verdict: "public", detail: "a visitor without login gets the same" };
  const note = !visitor || visitor.error ? "visitor check failed" : `visitor got HTTP ${visitor.status}`;
  const verdict = forB.ratio >= 0.9 ? "open" : "part";
  const severity = verdict === "open" && hasObjectId(url) && forB.total > 1 ? "high" : verdict === "open" ? "medium" : "low";
  return { verdict, severity, detail: `${detail}; ${note}` };
}
