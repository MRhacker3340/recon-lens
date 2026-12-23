// Old-library check: compares versions seen in script names, script text and page globals with the bundled advisory list.
import { LIBRARIES } from "./libs-data.js";

const VERSION = "[0-9][0-9.a-z_\\\\-]+"; // same version pattern Retire.js uses
// `.*` is bounded: on a one-line 5 MB bundle it would otherwise take minutes.
const compile = (pattern) => new RegExp(pattern.replaceAll("§§version§§", VERSION).replace(/(?<!\\)\.\*/g, ".{0,2000}"));
// A word the text must contain for the pattern to match, so most patterns are never run. "" = cannot tell.
export function requiredWord(pattern) {
  if (/[|]/.test(pattern)) return "";
  const plain = pattern.replace(/§§version§§/g, " ").replace(/\[(?:\\.|[^\]])*\]/g, " ").replace(/\((?:[^()]|\([^()]*\))*\)[?*{]/g, " ").replace(/\\./g, " ").replace(/\w(?=[?*{])/g, " ").replace(/\{[\d,]+\}/g, " ");
  return (plain.match(/[A-Za-z_]{4,}/g) || []).sort((a, b) => b.length - a.length)[0] || "";
}
const RULES = LIBRARIES.map((lib) => ({
  lib,
  uri: (lib.uri || []).map((p) => compile(p)),
  file: (lib.file || []).map((p) => compile(`^${p}$`)),
  content: (lib.content || []).map((p) => ({ pattern: compile(p), word: requiredWord(p) })),
  replace: (lib.replace || []).map((p) => {
    const [, pattern, template] = p.match(/^\/(.*[^\\])\/([^/]+)\/$/s);
    return { pattern: compile(pattern), template };
  }),
}));

export const GLOBAL_PATHS = LIBRARIES.flatMap((lib) => lib.paths || []);
const LIB_BY_PATH = new Map(LIBRARIES.flatMap((lib) => (lib.paths || []).map((path) => [path, lib])));

const comparable = (part) => (part === undefined ? 0 : /^\d+$/.test(part) ? Number(part) : part);

// Same ordering as Retire.js: a number is newer than text, so 1.9.0 is above 1.9.0-beta1.
export function isAtOrAbove(version, other) {
  const a = version.split(/[.-]/);
  const b = other.split(/[.-]/);
  for (let i = 0; i < Math.max(a.length, b.length); i += 1) {
    const x = comparable(a[i]);
    const y = comparable(b[i]);
    if (typeof x !== typeof y) return typeof x === "number";
    if (x > y) return true;
    if (x < y) return false;
  }
  return true;
}

function advisories(lib, version) {
  return lib.vulns.filter((v) => (!v.below || !isAtOrAbove(version, v.below))
    && (!v.atOrAbove || isAtOrAbove(version, v.atOrAbove)) && !v.excludes?.includes(version));
}

function result(lib, rawVersion) {
  const version = String(rawVersion).replace(/[.-]min$/, "").replace(/[.-]+$/, "");
  if (!/^\d+(?:\.[\w-]+)+$/.test(version) || version.length > 40) return null; // "3" alone is too vague to judge
  const vulns = advisories(lib, version);
  return vulns.length ? { name: lib.name, version, vulns } : null;
}

// Several list entries can share a name (jQuery UI and its dialog, tooltip…): keep the advisories of all of them.
export function mergeLibrary(into, hit) {
  const id = `${hit.name}|${hit.version}`;
  const known = into.get(id);
  if (!known) into.set(id, { ...hit, vulns: [...hit.vulns] });
  else for (const v of hit.vulns) if (!known.vulns.some((k) => k.id === v.id && k.summary === v.summary)) known.vulns.push(v);
  return into.get(id);
}

export function findLibraries(url, source = "") {
  let path = "";
  try { path = new URL(url).pathname; } catch { /* inline script */ }
  const file = path.split("/").pop();
  const found = new Map();
  const add = (lib, version) => {
    const hit = version && result(lib, version);
    if (hit) mergeLibrary(found, hit);
  };
  for (const rule of RULES) {
    if (path) {
      for (const pattern of rule.uri) add(rule.lib, path.match(pattern)?.[1]);
      for (const pattern of rule.file) add(rule.lib, file.match(pattern)?.[1]);
    }
    if (!source) continue;
    for (const { pattern, word } of rule.content) if (!word || source.includes(word)) add(rule.lib, source.match(pattern)?.[1]);
    for (const { pattern, template } of rule.replace) {
      const match = source.match(pattern);
      if (match) add(rule.lib, template.replace(/\$(\d)/g, (_, n) => match[n] || ""));
    }
  }
  return [...found.values()];
}

// `values` comes from the page, so anything that is not a plain version text is ignored.
export function librariesFromGlobals(values) {
  return (Array.isArray(values) ? values : []).slice(0, 200).flatMap((row) => {
    const lib = Array.isArray(row) && LIB_BY_PATH.get(row[0]);
    const hit = lib && typeof row[1] === "string" && result(lib, row[1]);
    return hit ? [hit] : [];
  });
}
