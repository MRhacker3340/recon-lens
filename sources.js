// Source maps (original code) and Next.js page lists. Pure logic; everything read here is untrusted.
const MAX_FILES = 5000;
const NOT_THEIR_CODE = /(?:^|\/)node_modules\/|^\(?webpack\)?\/|(?:^|\/)webpack\/(?:runtime|bootstrap)|^(?:external |ignored\||vite\/|\0)|\/\.pnpm\//;

export function cleanSourcePath(value) {
  return String(value).replace(/^webpack(?:-internal)?:\/\/\/?(?:[^/]*\/(?=\.|\(|src|app|pages))?/, "").replace(/^(?:\.{1,2}\/)+/, "").replace(/[?].*$/, "").slice(0, 300) || "unnamed";
}

export function parseSourceMap(text) {
  const map = JSON.parse(text.replace(/^\s*\)\]\}'[^\n{]*\n?/, ""));
  const files = [];
  let skipped = 0;
  let missing = 0;
  for (const part of Array.isArray(map.sections) ? map.sections.map((s) => s?.map) : [map]) {
    if (!part || !Array.isArray(part.sources)) continue;
    for (const [i, source] of part.sources.entries()) {
      const path = cleanSourcePath(source ?? "");
      if (NOT_THEIR_CODE.test(path) || NOT_THEIR_CODE.test(String(source))) skipped += 1;
      else if (typeof part.sourcesContent?.[i] !== "string") missing += 1;
      else if (files.length < MAX_FILES) files.push({ path, content: part.sourcesContent[i] });
    }
  }
  return { files, skipped, missing };
}

// `show` returns the text that may be displayed (keys masked); it must keep the line numbers.
export function searchSources(files, query, show = (file) => file.content, limit = 100) {
  const wanted = query.toLowerCase();
  const hits = [];
  for (const file of files) {
    if (!file.content.toLowerCase().includes(wanted)) continue;
    let shown;
    for (const [i, raw] of file.content.split("\n").entries()) {
      if (!raw.toLowerCase().includes(wanted)) continue;
      shown ||= show(file).split("\n");
      const line = shown[i] ?? "";
      const at = Math.max(0, line.toLowerCase().indexOf(wanted));
      hits.push({ file, line: i + 1, text: line.trim().length <= 200 ? line.trim() : line.slice(Math.max(0, at - 80), at + 120) });
      if (hits.length >= limit) return hits;
    }
  }
  return hits;
}

const plainPath = (path) => typeof path === "string" && /^\/[\w\-./[\]@~%+]{0,200}$/.test(path);

// App Router: /_next/static/chunks/app/(shop)/cart/@modal/page-1a2b.js -> /cart
export function routeFromChunk(value) {
  const match = String(value).match(/static\/chunks\/app\/((?:[\w\-.[\]()@~%+]+\/)*)(page|route)-[\w-]+\.js/);
  if (!match) return "";
  let parts;
  try { parts = decodeURIComponent(match[1]).split("/").filter(Boolean); } catch { return ""; }
  return `/${parts.filter((p) => !/^\([^.)]*\)$/.test(p) && !p.startsWith("@")).join("/")}`;
}

export function nextRoutes(sortedPages, texts) {
  const routes = new Set((Array.isArray(sortedPages) ? sortedPages : []).slice(0, 3000).filter((p) => plainPath(p) && !/^\/_(?:app|error|document)$/.test(p)));
  for (const text of texts) {
    for (const [chunk] of String(text).matchAll(/static\/chunks\/app\/[\w\-.[\]()@~%+/]{0,300}(?:page|route)-[\w-]+\.js/g)) {
      const route = routeFromChunk(chunk);
      if (plainPath(route) && routes.size < 3000) routes.add(route);
    }
  }
  return [...routes].sort();
}

export function findServerActions(source) {
  const actions = new Map();
  for (const [, id, name] of source.matchAll(/createServerReference\)?\(\s*["']([0-9a-f]{40,42})["'](?:[^()]{0,120}?["']([\w$]{1,80})["'])?\s*\)/g)) {
    if (actions.size < 200) actions.set(id, { id, name: name || "" });
  }
  return [...actions.values()];
}
