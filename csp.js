// Would an injected script run under the page's Content-Security-Policy? Pure logic.
const HOSTS_WITH_WAYS_ROUND = /(?:^|\/\/|\.)(?:cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|unpkg\.com|ajax\.googleapis\.com|www\.google\.com|accounts\.google\.com|www\.googleapis\.com|storage\.googleapis\.com|[\w*-]+\.s3\.amazonaws\.com)(?:[:/]|$)/i;

export function parsePolicies(headerValue, metaValues = []) {
  // Several headers arrive joined by commas; each one is a policy of its own and all of them apply.
  return [...String(headerValue || "").split(","), ...metaValues].map((text) => {
    const policy = {};
    for (const part of text.split(";")) {
      const [name, ...values] = part.trim().split(/\s+/);
      const key = name.toLowerCase();
      // Nonces change per load and are not needed for the verdict, so they are not kept.
      if (key && !Object.hasOwn(policy, key)) policy[key] = values.map((v) => v.replace(/^'nonce-.*$/i, "'nonce'"));
    }
    return policy;
  }).filter((policy) => Object.keys(policy).length);
}

const sourcesFor = (policy, directive) => policy[directive] || policy["script-src"] || policy["default-src"] || null;
const has = (sources, keyword) => sources.some((s) => s.toLowerCase() === keyword);

function inlineAllowed(policy, directive) {
  if (policy.sandbox && !has(policy.sandbox, "allow-scripts")) return false;
  const sources = sourcesFor(policy, directive);
  if (!sources) return true;
  return has(sources, "'unsafe-inline'") && !sources.some((s) => /^'(?:nonce|sha(?:256|384|512)-|strict-dynamic)/i.test(s));
}

// kind: "attr" (event handler, what innerHTML needs), "element" (<script> written into the page), "eval", "url" (javascript: link)
export function cspVerdict(csp, page, kind, sink = false) {
  if (!csp || !page || csp.page !== page) return { state: "unknown", text: "CSP not checked for this page: run Audit headers here to see whether a script could run." };
  if (!csp.policies) return { state: "unknown", text: `CSP unknown: ${csp.why}. Look at the page's own response in DevTools.` };
  if (!csp.policies.length) return { state: "runs", text: "CSP: none, so an injected script would run." };
  if (sink && csp.policies.some((p) => p["require-trusted-types-for"]?.some((v) => v.toLowerCase() === "'script'"))) {
    return { state: "blocked", text: "CSP: Trusted Types is on, so plain text cannot reach this code unless a policy lets it through. Look for a weak policy." };
  }
  if (kind === "eval") {
    const open = csp.policies.every((p) => { const s = sourcesFor(p, "script-src"); return !s || has(s, "'unsafe-eval'"); });
    return open ? { state: "runs", text: "CSP: allows eval, so injected code would run." } : { state: "blocked", text: "CSP: blocks eval." };
  }
  const directive = kind === "attr" ? "script-src-attr" : "script-src-elem";
  if (csp.policies.every((p) => inlineAllowed(p, directive))) return { state: "runs", text: "CSP: does not stop inline script, so an injected script would run." };
  const lists = csp.policies.map((p) => sourcesFor(p, "script-src-elem") || ["*"]);
  const open = (s) => /^(?:\*|https?:|data:|blob:)$/i.test(s) || HOSTS_WITH_WAYS_ROUND.test(s);
  const strict = lists.some((l) => has(l, "'strict-dynamic'"));
  const holes = strict || !lists.every((l) => l.some(open)) ? [] : [...new Set(lists.flat().filter((s) => open(s)))];
  return { state: "blocked", text: `CSP: blocks inline script.${holes.length && kind !== "url" ? ` Possible way round: scripts are allowed from ${holes.slice(0, 3).join(", ")}.` : ""}` };
}
