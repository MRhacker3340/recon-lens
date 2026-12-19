const SENSITIVE_NAMES = new Set([
  "token", "secret", "password", "passwd", "apikey", "accesskey", "auth",
  "authorization", "session", "sessionid", "sid", "jwt", "signature",
  "sig", "credential", "code", "assertion", "ticket", "samlresponse",
]);
const SENSITIVE_SEGMENTS = new Set([
  "token", "secret", "password", "passwd", "auth", "authorization",
  "session", "sessionid", "sid", "jwt", "signature", "sig", "credential",
  "assertion", "ticket", "samlresponse",
]);

const SECRET_SIGNATURES = [
  {
    type: "AWS access key ID pattern",
    confidence: "medium",
    pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
  },
  {
    type: "GitHub token pattern",
    confidence: "high",
    pattern: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g,
  },
  {
    type: "JWT-like token",
    confidence: "medium",
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    type: "Private key header",
    confidence: "high",
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
  },
  {
    type: "Hardcoded credential-like assignment",
    confidence: "low",
    pattern: /(?:api[-_]?key|client[-_]?secret|access[-_]?token|authorization|password|passwd|secret)\s*["']?\s*[:=]\s*["']((?!(?:your|example|test|dummy|placeholder|changeme|replace|process\.env)\b)[^"'`\r\n]{12,})["']/gi,
  },
];

export function sensitiveParameter(name) {
  const lowered = String(name).toLowerCase();
  const compact = lowered.replace(/[-_]/g, "");
  if (SENSITIVE_NAMES.has(compact)) return true;
  const segments = lowered.split(/[-_]/);
  return segments.some((segment) => SENSITIVE_SEGMENTS.has(segment))
    || (segments.includes("api") && segments.includes("key"))
    || (segments.includes("access") && segments.includes("key"));
}

export function sanitizeUrl(value) {
  try {
    const url = new URL(value);
    if (!["http:", "https:"].includes(url.protocol)) return "";
    url.username = "";
    url.password = "";
    url.hash = "";

    for (const key of [...url.searchParams.keys()]) {
      if (sensitiveParameter(key)) {
        url.searchParams.set(key, "[REDACTED]");
      }
    }
    return url.href;
  } catch {
    return "";
  }
}

const SENSITIVE_HEADER_NAMES = new Set([
  "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-csrf-token",
]);

function sanitizeExportText(value) {
  let text = String(value).replace(/https?:\/\/[^\s"'<>]+/gi, (match) => {
    const trailing = match.match(/[),.;!?]+$/)?.[0] || "";
    const url = trailing ? match.slice(0, -trailing.length) : match;
    return `${sanitizeUrl(url) || url}${trailing}`;
  });
  text = text.replace(/-----BEGIN [^\r\n]*PRIVATE KEY-----[\s\S]*?(?:-----END [^\r\n]*PRIVATE KEY-----|$)/gi, "[REDACTED PRIVATE KEY]");
  for (const signature of SECRET_SIGNATURES) {
    signature.pattern.lastIndex = 0;
    text = text.replace(signature.pattern, "[REDACTED]");
  }
  text = text.replace(/\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-csrf-token)\s*:\s*[^\r\n]*/gi,
    "$1: [REDACTED]");
  text = text.replace(/(^|[?&\s{,])(["']?)([A-Za-z0-9_.-]+)\2(\s*[:=]\s*)(["']?)([^"'`,;&\r\n}&]*)(["']?)/g,
    (match, prefix, keyQuote, key, separator, valueQuote, value, endQuote) => (
      sensitiveParameter(key)
        ? `${prefix}${keyQuote}${key}${keyQuote}${separator}${valueQuote}[REDACTED]${endQuote}`
        : match
    ));
  return text;
}

export function sanitizeExportData(value, key = "") {
  if (sensitiveParameter(key)) return "[REDACTED]";
  if (typeof value === "string") return sanitizeExportText(value);
  if (Array.isArray(value)) {
    if (value.every((entry) => Array.isArray(entry) && entry.length === 2)) {
      return value.map(([name, entry]) => {
        const header = String(name).toLowerCase();
        return [
          sanitizeExportData(name),
          SENSITIVE_HEADER_NAMES.has(header) ? "[REDACTED]" : sanitizeExportData(entry, header),
        ];
      });
    }
    return value.map((entry) => sanitizeExportData(entry));
  }
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([name, entry]) => [
      name,
      SENSITIVE_HEADER_NAMES.has(name.toLowerCase()) ? "[REDACTED]" : sanitizeExportData(entry, name),
    ]));
  }
  return value;
}

export function pageRequestUrl(value) {
  const url = new URL(value);
  if (!["http:", "https:"].includes(url.protocol)) {
    throw new TypeError("Only HTTP and HTTPS pages are supported.");
  }
  url.username = "";
  url.password = "";
  url.search = "";
  url.hash = "";
  return url;
}

export function missingSecurityHeaders(protocol, headerEntries) {
  return securityHeaderStatus(protocol, headerEntries)
    .filter((header) => header.status === "missing")
    .map((header) => header.name);
}

export function securityHeaderStatus(protocol, headerEntries) {
  const headers = new Map(
    [...headerEntries].map(([name, value]) => [String(name).toLowerCase(), String(value)]),
  );
  const csp = headers.get("content-security-policy") || "";
  const hasFrameAncestors = /(?:^|;)\s*frame-ancestors(?:\s|;|$)/i.test(csp);
  return [
    { name: "Content-Security-Policy", status: headers.has("content-security-policy") ? "present" : "missing" },
    {
      name: "Strict-Transport-Security",
      status: protocol === "https:" ? (headers.has("strict-transport-security") ? "present" : "missing") : "not applicable",
    },
    { name: "X-Content-Type-Options", status: headers.has("x-content-type-options") ? "present" : "missing" },
    {
      name: "Clickjacking protection",
      status: headers.has("x-frame-options") || hasFrameAncestors ? "present" : "missing",
    },
  ];
}

export function analyzeCookieFlags(cookies, protocol) {
  return cookies.map((cookie) => {
    const name = String(cookie.name || "");
    const sameSite = String(cookie.sameSite || "unspecified").toLowerCase();
    const secure = Boolean(cookie.secure);
    const httpOnly = Boolean(cookie.httpOnly);
    const flags = [];
    if (/(?:sess|sid|token|auth|jwt)/i.test(name) && !httpOnly) {
      flags.push("Session-like cookie lacks HttpOnly");
    }
    if (protocol === "https:" && !secure) flags.push("Cookie lacks Secure on HTTPS page");
    if (["none", "no_restriction"].includes(sameSite) && !secure) {
      flags.push("SameSite=None without Secure");
    }
    if (["", "unspecified"].includes(sameSite)) flags.push("SameSite is missing or unspecified");
    return {
      name,
      domain: String(cookie.domain || ""),
      path: String(cookie.path || "/"),
      secure,
      httpOnly,
      sameSite,
      session: cookie.expirationDate == null,
      expires: Number.isFinite(cookie.expirationDate) ? cookie.expirationDate : null,
      flags,
    };
  });
}

export function detectTechnologies({ generators = [], scripts = [], markers = [] }) {
  const found = new Map();
  const add = (name, version, confidence, evidence) => {
    const key = `${name}:${version || "unknown"}`;
    const current = found.get(key);
    if (current) {
      if (!current.evidence.includes(evidence)) current.evidence.push(evidence);
      if (confidence === "high") current.confidence = confidence;
      return;
    }
    found.set(key, { name, version: version || "not exposed", confidence, evidence: [evidence] });
  };
  const addFromText = (text, name, pattern, evidence) => {
    const match = text.match(pattern);
    if (match) add(name, match[1] || "", "high", evidence);
  };

  for (const raw of generators) {
    const value = String(raw);
    addFromText(value, "WordPress", /wordpress\s*([0-9]+(?:\.[0-9]+){1,2})?/i, "generator metadata");
    addFromText(value, "Drupal", /drupal\s*([0-9]+(?:\.[0-9]+){0,2})?/i, "generator metadata");
    addFromText(value, "Joomla", /joomla!?\s*([0-9]+(?:\.[0-9]+){0,2})?/i, "generator metadata");
  }

  for (const raw of scripts) {
    let path = "";
    try {
      path = new URL(raw).pathname.toLowerCase();
    } catch {
      continue;
    }
    if (/\/wp-(?:content|includes)\//.test(path)) {
      add("WordPress", "", "medium", "script path");
    }
    if (/\/_next\/static\//.test(path)) add("Next.js", "", "high", "script path");
    if (/\/react(?:-dom)?(?:[./-]|$)/.test(path)) add("React", "", "medium", "script path");
    if (/\/vue(?:\.runtime)?(?:[./-]|$)/.test(path)) add("Vue.js", "", "medium", "script path");
    if (/\/@angular\//.test(path)) add("Angular", "", "medium", "script path");

    const jquery = path.match(/jquery(?:[-/])([0-9]+(?:\.[0-9]+){1,2})/);
    if (jquery) add("jQuery", jquery[1], "high", "script filename");
    const bootstrap = path.match(/bootstrap(?:\.bundle)?(?:[-/])([0-9]+(?:\.[0-9]+){1,2})/);
    if (bootstrap) add("Bootstrap", bootstrap[1], "high", "script filename");
  }

  for (const raw of markers) {
    const marker = String(raw);
    const angular = marker.match(/^ng-version=([0-9]+(?:\.[0-9]+){1,2})$/i);
    if (angular) add("Angular", angular[1], "high", "DOM version attribute");
    else if (marker === "data-reactroot") add("React", "", "high", "DOM marker");
    else if (marker === "__NEXT_DATA__") add("Next.js", "", "high", "DOM marker");
    else if (marker === "data-v-app") add("Vue.js", "", "high", "DOM marker");
  }
  return [...found.values()].sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
}

export function isS3Reference(value) {
  try {
    const hostname = new URL(value).hostname.toLowerCase();
    return /^(?:[a-z0-9.-]+\.)?s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$/.test(hostname);
  } catch {
    return false;
  }
}

export function findSecretIndicators(source) {
  const matches = [];
  let truncated = false;
  for (const signature of SECRET_SIGNATURES) {
    signature.pattern.lastIndex = 0;
    for (const match of source.matchAll(signature.pattern)) {
      if (matches.length >= 50) {
        truncated = true;
        break;
      }
      const value = match[1] || match[0];
      const start = match.index + (match[1] ? match[0].indexOf(match[1]) : 0);
      const before = source.slice(0, start);
      const lastLineBreak = before.lastIndexOf("\n");
      const entry = {
        type: signature.type,
        confidence: signature.confidence,
        masked: value.length < 12 ? "****" : `${value.slice(0, 4)}…${value.slice(-4)}`,
        line: before.split("\n").length,
        column: start - lastLineBreak,
      };
      // Non-enumerable: spread and JSON exports skip it; only the Reveal button reads it.
      Object.defineProperty(entry, "raw", { value, enumerable: false });
      matches.push(entry);
    }
    if (truncated) break;
  }
  return { matches, truncated };
}

export function classifyComment(text) {
  const value = String(text).trim();
  const tags = [];
  if (/\bTODO\b/i.test(value)) tags.push("todo");
  if (/\bFIXME\b/i.test(value)) tags.push("fixme");
  if (/https?:\/\/[^\s"'<>]+/i.test(value)) tags.push("url");
  if (value.startsWith("/")) tags.push("path");
  if (SECRET_SIGNATURES.some(({ pattern }) => {
    pattern.lastIndex = 0;
    return pattern.test(value);
  })) tags.push("credential-like");
  if (/\b(?:debug|test|staging|internal)\b/i.test(value)) tags.push("debug");
  return tags;
}

export function extractParameterNames(pageUrl, links = [], forms = []) {
  const names = new Set();
  for (const value of [pageUrl, ...links, ...forms.map((form) => form.action)]) {
    try {
      for (const name of new URL(value, pageUrl).searchParams.keys()) names.add(name);
    } catch {
      continue;
    }
  }
  const hidden = new Set();
  for (const form of forms) {
    for (const field of form.fields || []) {
      if (!field.name) continue;
      names.add(field.name);
      if (String(field.type).toLowerCase() === "hidden") hidden.add(field.name);
    }
  }
  return {
    all: [...names].sort((a, b) => a.localeCompare(b)),
    hidden: [...hidden].sort((a, b) => a.localeCompare(b)),
  };
}

export function extractJsEndpoints(source, baseUrl, limit = 200) {
  const maxItems = Math.max(1, Math.min(Number.isInteger(limit) ? limit : 200, 200));
  const endpoints = new Map();
  const operations = new Set();
  let truncated = false;
  const addEndpoint = (raw, kind) => {
    try {
      const url = sanitizeUrl(new URL(raw, baseUrl).href);
      if (!url || endpoints.has(url)) return true;
      if (endpoints.size >= maxItems) {
        truncated = true;
        return false;
      }
      endpoints.set(url, { url, kind });
      return true;
    } catch {
      return true;
    }
  };
  const literals = /(["'`])((?:https?:\/\/|\/\/|\/)[^"'`\s<>]{1,2048})\1/g;
  for (const match of source.matchAll(literals)) {
    const raw = match[2];
    let path;
    try {
      path = new URL(raw, baseUrl).pathname;
    } catch {
      continue;
    }
    if (!/^\/(?:api|v\d+|graphql|rest|auth|oauth|rpc|service)(?:\/|$)/i.test(path)) continue;
    if (/^\/(?:api|rest|v\d+)\/?$/i.test(path)) continue; // bare prefixes like "/api" are base URLs, not endpoints
    if (!addEndpoint(raw, "API-like path")) break;
  }

  const calls = /(?:fetch|axios(?:\.[\w$]+)?)\s*\(\s*(["'`])([^"'`\s<>]{1,2048})\1/g;
  for (const match of source.matchAll(calls)) {
    if (!addEndpoint(match[2], "request call")) break;
  }
  const xhrCalls = /\.open\s*\(\s*(["'`])[^"'`]*\1\s*,\s*(["'`])([^"'`\s<>]{1,2048})\2/g;
  for (const match of source.matchAll(xhrCalls)) {
    if (!addEndpoint(match[3], "XHR request")) break;
  }

  const operationPattern = /\b(query|mutation|subscription)\s+([_A-Za-z][_0-9A-Za-z]*)/g;
  for (const match of source.matchAll(operationPattern)) {
    if (operations.size >= maxItems) {
      truncated = true;
      break;
    }
    operations.add(`${match[1]} ${match[2]}`);
  }
  return {
    endpoints: [...endpoints.values()].slice(0, maxItems),
    operations: [...operations].sort(),
    truncated,
  };
}

export function formatEndpoints(urls, format, origin = "") {
  const values = [...new Set(urls.map((value) => String(value)))];
  if (format === "curl") {
    return values.map((value) => `curl -sk '${value.replaceAll("'", "'\\''")}'`).join("\n");
  }
  if (format === "nuclei") return values.join("\n");
  if (format === "ffuf") {
    const paths = new Set();
    for (const value of values) {
      try {
        paths.add(new URL(value, origin).pathname);
      } catch {
        continue;
      }
    }
    return [...paths].join("\n");
  }
  throw new TypeError("Unsupported endpoint format.");
}

export function rankReflection(hit) {
  const context = String(hit.context || "").toLowerCase();
  if (hit.encoded || context === "text") return "low";
  if (context === "script" || /^attr:on/i.test(context)) return "high";
  if (context === "attr:href" && !hit.encoded) return "high";
  if (context.startsWith("attr:") || context === "url") return "medium";
  return "low";
}

export function classifyCors(acao, acac, requestOrigin) {
  if (!requestOrigin) return "inconclusive (no Origin sent)";
  const allowedOrigin = String(acao || "").trim();
  if (!allowedOrigin && !String(acac || "").trim()) return "no CORS headers (or no Origin sent; confirm in Burp)";
  if (allowedOrigin === "*") return "wildcard";
  if (allowedOrigin === requestOrigin) {
    return String(acac || "").trim().toLowerCase() === "true"
      ? "credentials-with-reflection"
      : "reflects-arbitrary-origin";
  }
  return `fixed allowlist only (${allowedOrigin.slice(0, 200)})`;
}

export function decodeJwt(token) {
  if (typeof token !== "string" || token.length > 65_536) return null;
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts.every((part) => /^[A-Za-z0-9_-]*$/.test(part))) {
    return null;
  }
  const decodePart = (part) => {
    const base64 = part.replaceAll("-", "+").replaceAll("_", "/");
    const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, "=");
    const bytes = Uint8Array.from(atob(padded), (char) => char.charCodeAt(0));
    return JSON.parse(new TextDecoder().decode(bytes));
  };
  try {
    const header = decodePart(parts[0]);
    const payload = decodePart(parts[1]);
    if (!header || typeof header !== "object" || Array.isArray(header)
      || !payload || typeof payload !== "object" || Array.isArray(payload)) return null;
    const flags = [];
    const algorithm = String(header.alg || "").toLowerCase();
    if (algorithm === "none") flags.push("alg-none");
    if (/^hs(?:256|384|512)$/.test(algorithm)) flags.push("symmetric-alg");
    if (Object.hasOwn(payload, "exp")) {
      if (Number(payload.exp) * 1000 < Date.now()) flags.push("expired");
    } else {
      flags.push("no-exp");
    }
    if (Object.hasOwn(header, "kid")) flags.push("kid-present");
    if (Object.hasOwn(header, "jku") || Object.hasOwn(header, "x5u")) flags.push("jku/x5u-present");
    const hasPrivilegedClaim = (value) => {
      if (!value || typeof value !== "object") return false;
      return Object.entries(value).some(([key, nested]) =>
        /role|admin|scope|perm|group|tenant/i.test(key) || hasPrivilegedClaim(nested));
    };
    if (hasPrivilegedClaim(payload)) flags.push("privileged-claim");
    return { header, payload, flags };
  } catch {
    return null;
  }
}

export function pathTemplate(value) {
  let pathname;
  try {
    pathname = new URL(value).pathname;
  } catch {
    return "";
  }
  return pathname.split("/").map((segment) => {
    if (/^\d+$/.test(segment) || /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(segment)) {
      return "{id}";
    }
    if (/^[0-9a-f]{16,}$/i.test(segment)
      || (/^[A-Za-z0-9_-]{24,}={0,2}$/.test(segment) && /\d/.test(segment) && /[A-Za-z]/.test(segment) && !/^[a-z]+(?:-[a-z0-9]+)+$/.test(segment))) {
      return "{token}";
    }
    return segment;
  }).join("/");
}

export function stripDevtoolsHeaders(headers = []) {
  const alwaysSensitive = new Set([
    "cookie", "set-cookie", "authorization", "x-api-key", "x-csrf-token",
  ]);
  return [...new Set(headers
    .map((header) => String(header.name || "").trim().toLowerCase())
    .filter((name) => name && !alwaysSensitive.has(name) && !sensitiveParameter(name)))];
}

export function extractPostDataNames(text, contentType = "") {
  if (typeof text !== "string" || text.length > 16_384) return [];
  const names = new Set();
  const add = (name) => {
    const value = String(name);
    if (value && !value.split(/[.[\]]+/).some((part) => sensitiveParameter(part))) names.add(value);
  };
  if (/application\/x-www-form-urlencoded/i.test(contentType)) {
    for (const [name] of new URLSearchParams(text)) add(name);
  } else if (/(?:application\/json|\+json)(?:\s*;|$)/i.test(contentType)) {
    try {
      const body = JSON.parse(text);
      if (!body || typeof body !== "object" || Array.isArray(body)) return [];
      for (const [name, value] of Object.entries(body)) {
        add(name);
        if (value && typeof value === "object" && !Array.isArray(value) && !sensitiveParameter(name)) {
          for (const child of Object.keys(value)) add(`${name}.${child}`);
        }
      }
    } catch {
      return [];
    }
  }
  return [...names].sort((a, b) => a.localeCompare(b));
}

export function findSourceMapReference(source, scriptUrl, headerValue = "") {
  const comment = source.match(/\/\/[#@]\s*sourceMappingURL\s*=\s*(\S+)|\/\*[#@]\s*sourceMappingURL\s*=\s*([^*]+)\*\//);
  const reference = headerValue || comment?.[1] || comment?.[2]?.trim();
  if (!reference || /^data:/i.test(reference)) return "";
  try {
    return sanitizeUrl(new URL(reference, scriptUrl).href);
  } catch {
    return "";
  }
}

export function isSourceMapBody(status, text) {
  return status === 200 && /^\s*(?:\)\]\}'\s*)?\{[\s\S]*"(?:version|mappings|sources)"\s*:/.test(text);
}

export function analyzeClientSideHints(source) {
  const count = (pattern) => [...source.matchAll(pattern)].length;
  const messageListeners = count(/addEventListener\s*\(\s*["'`]message["'`]/g)
    + count(/\.onmessage\s*=/g);
  return [
    { type: "postMessage references", count: count(/\.postMessage\s*\(/g) },
    { type: "message listeners", count: messageListeners },
    { type: "origin-check references", count: count(/(?:\.origin\s*(?:===|!==)|\b(?:event|evt|messageEvent)\.origin\b)/g) },
    { type: "innerHTML references", count: count(/\binnerHTML\b/g) },
    { type: "document.write references", count: count(/\bdocument\.write(?:ln)?\s*\(/g) },
    { type: "eval references", count: count(/\beval\s*\(/g) },
    { type: "location references", count: count(/\blocation(?:\.(?:href|assign|replace))?\b/g) },
  ].filter((hint) => hint.count > 0);
}

export function findMessageListenerCandidates(source, contextLength = 500) {
  const text = String(source);
  const windowSize = Math.max(100, Math.min(Number.isInteger(contextLength) ? contextLength : 500, 1000));
  const listenerPattern = /addEventListener\s*\(\s*["'`]message["'`]|(?:\bonmessage\b|\.[\w$]+\.onmessage)\s*=/g;
  const candidates = [];
  for (const match of text.matchAll(listenerPattern)) {
    const context = text.slice(match.index, match.index + windowSize);
    if (/\.origin\b/.test(context)) continue;
    const lineStart = text.lastIndexOf("\n", match.index - 1);
    candidates.push({
      line: text.slice(0, match.index).split("\n").length,
      column: match.index - lineStart,
      contextLength: windowSize,
    });
  }
  return candidates;
}

export function archiveSearchUrl(value) {
  const page = pageRequestUrl(value);
  const pagePath = page.pathname.endsWith("/") ? page.pathname : `${page.pathname}*`;
  const search = new URL("https://web.archive.org/cdx/search/cdx");
  search.search = new URLSearchParams({
    url: `${page.origin}${pagePath}`,
    output: "json",
    fl: "original,timestamp,statuscode",
    filter: "statuscode:200",
    collapse: "urlkey",
    limit: "100",
  }).toString();
  return search;
}

export function archiveSnapshotUrl(timestamp, original) {
  let safeOriginal;
  try {
    safeOriginal = pageRequestUrl(original).href;
  } catch {
    safeOriginal = "";
  }
  if (!safeOriginal || !/^\d{14}$/.test(timestamp)) {
    throw new TypeError("Invalid archive result.");
  }
  return `https://web.archive.org/web/${timestamp}id_/${safeOriginal}`;
}

// Next.js/React SSR leaves empty comments and "$", "/$", "$?", "$!" Suspense markers: not developer comments.
export function isNoiseComment(text) {
  const value = String(text).trim();
  return !value || /^\/?\$[?!]?$/.test(value) || /^\/?(?:react-text|ko|\/ko)\b/.test(value);
}

const DAY = 86_400;

export function auditSecurityHeaders(protocol, headerEntries) {
  const headers = new Map([...headerEntries].map(([n, v]) => [String(n).toLowerCase(), String(v)]));
  const has = (n) => headers.has(n);
  const get = (n) => headers.get(n) || "";
  const checks = [];
  const add = (name, status, severity, note, value = "") => checks.push({ name, status, severity, note, value });

  const csp = get("content-security-policy");
  if (!csp) {
    add("Content-Security-Policy", "missing", "info",
      has("content-security-policy-report-only") ? "Only Report-Only is set; nothing is enforced." : "No CSP; XSS has no second line of defence.");
  } else {
    const directives = new Map(csp.split(";").map((d) => d.trim().split(/\s+/)).filter((d) => d[0])
      .map(([k, ...v]) => [k.toLowerCase(), v.map((x) => x.toLowerCase())]));
    const script = directives.get("script-src") || directives.get("default-src") || [];
    const weak = [];
    const nonceOrHash = script.some((v) => /^'(?:nonce-|sha(?:256|384|512)-)/.test(v)) || script.includes("'strict-dynamic'");
    if (script.includes("'unsafe-inline'") && !nonceOrHash) weak.push("'unsafe-inline' in script-src");
    if (script.includes("'unsafe-eval'")) weak.push("'unsafe-eval' in script-src");
    for (const v of ["*", "https:", "http:", "data:"]) if (script.includes(v)) weak.push(`${v} in script-src`);
    if (!directives.has("script-src") && !directives.has("default-src")) weak.push("no script-src/default-src");
    if (!directives.has("object-src") && !(directives.get("default-src") || []).includes("'none'")) weak.push("no object-src");
    if (!directives.has("base-uri")) weak.push("no base-uri");
    add("Content-Security-Policy", weak.length ? "weak" : "present", weak.length ? "low" : "ok",
      weak.length ? weak.join("; ") : "Enforced policy.", csp);
  }

  const hsts = get("strict-transport-security");
  if (protocol !== "https:") add("Strict-Transport-Security", "not applicable", "ok", "Page is not HTTPS.");
  else if (!hsts) add("Strict-Transport-Security", "missing", "low", "No HSTS on an HTTPS page.");
  else {
    const maxAge = Number((hsts.match(/max-age\s*=\s*"?(\d+)/i) || [])[1] || 0);
    const notes = [];
    if (maxAge < 180 * DAY) notes.push(`max-age ${maxAge}s is under 6 months`);
    if (!/includesubdomains/i.test(hsts)) notes.push("no includeSubDomains");
    if (!/preload/i.test(hsts)) notes.push("no preload");
    add("Strict-Transport-Security", maxAge < 180 * DAY ? "weak" : "present", maxAge < 180 * DAY ? "low" : "ok",
      notes.join("; ") || "Strong HSTS.", hsts);
  }

  const xfo = get("x-frame-options");
  const frameAncestors = /(?:^|;)\s*frame-ancestors\s+([^;]*)/i.exec(csp)?.[1]?.trim() || "";
  if (frameAncestors) add("Clickjacking protection", "present", "ok", `CSP frame-ancestors ${frameAncestors}`, frameAncestors);
  else if (/^(?:deny|sameorigin)$/i.test(xfo.trim())) add("Clickjacking protection", "present", "ok", `X-Frame-Options ${xfo}`, xfo);
  else add("Clickjacking protection", "missing", "info",
    xfo ? `X-Frame-Options "${xfo}" is not DENY/SAMEORIGIN.` : "No X-Frame-Options or frame-ancestors; check sensitive actions for clickjacking.", xfo);

  const xcto = get("x-content-type-options");
  add("X-Content-Type-Options", /nosniff/i.test(xcto) ? "present" : "missing", /nosniff/i.test(xcto) ? "ok" : "info",
    /nosniff/i.test(xcto) ? "nosniff" : "Browsers may MIME-sniff responses.", xcto);
  const rp = get("referrer-policy");
  add("Referrer-Policy", rp ? (/unsafe-url|no-referrer-when-downgrade/i.test(rp) ? "weak" : "present") : "missing",
    rp && !/unsafe-url|no-referrer-when-downgrade/i.test(rp) ? "ok" : "info",
    rp ? (/unsafe-url|no-referrer-when-downgrade/i.test(rp) ? "Full URLs (with tokens in them) can leak to other sites." : rp) : "Browser default applies (strict-origin-when-cross-origin).", rp);
  for (const [name, note] of [["permissions-policy", "Permissions-Policy"], ["cross-origin-opener-policy", "Cross-Origin-Opener-Policy"],
    ["cross-origin-resource-policy", "Cross-Origin-Resource-Policy"]]) {
    add(note, has(name) ? "present" : "missing", has(name) ? "ok" : "info", has(name) ? get(name) : "Not set (hardening only).", get(name));
  }
  const acao = get("access-control-allow-origin");
  if (acao) add("Access-Control-Allow-Origin (page)", "present", acao === "*" ? "info" : "low",
    acao === "*" ? "Page readable cross-origin without credentials." : `Fixed or reflected origin: ${acao}. Use the CORS probe.`, acao);

  const disclosures = [];
  for (const name of ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "via", "x-runtime", "x-version"]) {
    if (!has(name)) continue;
    const value = get(name);
    disclosures.push({ name, value, versioned: /\d+\.\d+/.test(value) });
  }
  return { checks, disclosures, all: [...headers.entries()].sort(([a], [b]) => a.localeCompare(b)) };
}

export function archiveHostSearchUrl(value, limit = 2000) {
  const page = pageRequestUrl(value);
  const search = new URL("https://web.archive.org/cdx/search/cdx");
  search.search = new URLSearchParams({
    url: `${page.hostname}/*`,
    output: "json",
    fl: "original,timestamp,statuscode,mimetype",
    collapse: "urlkey",
    limit: String(limit),
  }).toString();
  return search;
}

const STATIC_EXT = /\.(?:png|jpe?g|gif|svg|webp|ico|bmp|woff2?|ttf|eot|otf|css|mp4|mp3|webm|avif)$/i;
const INTERESTING_EXT = /\.(?:json|xml|bak|old|orig|swp|zip|tar|gz|tgz|rar|7z|sql|db|sqlite|env|ini|conf|config|cfg|ya?ml|log|txt|csv|xlsx?|docx?|pdf|key|pem|p12|php|aspx?|jsp|cgi|sh|git|svn|ds_store|map)$/i;
const INTERESTING_PATH = /\/(?:api|graphql|admin|internal|debug|actuator|swagger|openapi|console|dashboard|config|backup|\.git|\.env|wp-admin|phpmyadmin|server-status|upload|export|import|reset|token|oauth|sso|saml)(?:[/._?-]|$)/i;

export function classifyArchiveRows(rows) {
  const data = Array.isArray(rows) ? rows.slice(1) : [];
  const urls = new Map();
  const years = new Map();
  const parameterNames = new Set();
  for (const row of data) {
    const [original, timestamp] = row;
    let url;
    try { url = new URL(original); } catch { continue; }
    if (!["http:", "https:"].includes(url.protocol) || STATIC_EXT.test(url.pathname)) continue;
    if (!/^\d{14}$/.test(String(timestamp))) continue;
    const year = String(timestamp).slice(0, 4);
    years.set(year, (years.get(year) || 0) + 1);
    for (const key of url.searchParams.keys()) parameterNames.add(key);
    const safe = sanitizeUrl(url.href);
    if (!safe) continue;
    const key = safe.replace(/^https?:/, "");
    if (!urls.has(key)) urls.set(key, { url: safe, timestamp: String(timestamp) });
  }
  const all = [...urls.values()].sort((a, b) => a.url.localeCompare(b.url));
  return {
    total: all.length,
    years: [...years.entries()].sort(([a], [b]) => a.localeCompare(b)),
    interestingFiles: all.filter((u) => INTERESTING_EXT.test(new URL(u.url).pathname) && !/\.js$/i.test(u.url)),
    sensitivePaths: all.filter((u) => INTERESTING_PATH.test(new URL(u.url).pathname)),
    withParameters: all.filter((u) => new URL(u.url).search),
    parameterNames: [...parameterNames].sort(),
    all,
  };
}

const SEV_ORDER = { high: 0, medium: 1, low: 2, info: 3 };

// Conservative on purpose: most programs treat missing headers / versions as informational.
export function buildFindings(c) {
  const out = [];
  const add = (severity, area, title, evidence = "", confirm = "") => out.push({ severity, area, title, evidence, confirm });
  if (c.headers) {
    for (const h of c.headers.checks || []) {
      if (h.severity === "ok") continue;
      add(h.severity, "Headers", `${h.name}: ${h.status}`, h.note);
    }
    for (const d of c.headers.disclosures || []) {
      add(d.versioned ? "low" : "info", "Headers", `Version disclosure in ${d.name}`, d.value, "Look up CVEs for the exact version.");
    }
  }
  for (const ck of c.cookies || []) {
    for (const flag of ck.flags || []) {
      const sev = /HttpOnly/.test(flag) ? "medium" : /Secure/.test(flag) ? "low" : "info";
      add(sev, "Cookies", `${ck.name}: ${flag}`, `${ck.domain}${ck.path}`);
    }
  }
  const short = (source) => {
    try {
      return new URL(source).pathname.split("/").filter(Boolean).pop() || source;
    } catch {
      return source;
    }
  };
  for (const ind of c.indicators || []) {
    add(ind.confidence === "high" ? "high" : ind.confidence === "medium" ? "medium" : "low", "JavaScript",
      `${ind.type} in ${short(ind.source)}`, `${ind.masked} · ${ind.source}:${ind.line}:${ind.column}`, "Reveal it in the JS tab and check whether the key is live and in scope.");
  }
  for (const jwt of c.jwtFlags || []) {
    if (jwt.flags.includes("alg-none")) add("high", "JavaScript", "JWT with alg:none embedded in page/script", jwt.source, "Candidate: check whether the server accepts unsigned tokens (confirm in Burp).");
  }
  for (const m of c.sourceMaps || []) {
    if (m.check === "EXPOSED") add("low", "JavaScript", "Source map exposed", m.url, "Download it and grep the original source for secrets and routes.");
  }
  for (const candidate of c.clientCandidates || []) {
    add("low", "JavaScript", "Message listener without a nearby origin-check reference (candidate)",
      `${candidate.source}:${candidate.line}:${candidate.column}`,
      `Static heuristic only: no .origin reference was found in the next ${candidate.contextLength} characters. Review the listener and any delegated validation manually; no message was sent.`);
  }
  for (const r of c.reflections || []) {
    if (r.rank === "high") add("medium", "Reflections", `Parameter "${r.param}" reflected in ${r.context}`, r.tag ? `<${r.tag}>` : "", "Candidate XSS: try a marker like x\"'<y in Burp.");
    else if (r.rank === "medium") add("low", "Reflections", `Parameter "${r.param}" reflected in ${r.context}`, r.tag ? `<${r.tag}>` : "");
  }
  for (const row of c.corsResults || []) {
    if (row.verdict === "credentials-with-reflection") add("high", "CORS", "Arbitrary origin reflected with credentials", row.url, "Confirm with Origin: https://evil.example in Burp while logged in.");
    else if (row.verdict === "reflects-arbitrary-origin") add("medium", "CORS", "Arbitrary origin reflected (no credentials)", row.url);
  }
  for (const cm of c.annotations?.comments || []) {
    if (cm.tags?.includes("credential-like")) add("high", "Comments", "Credential-like value in HTML comment", cm.masked || "", "Reveal it in the Recon tab.");
    else if (cm.tags?.some((t) => ["url", "path", "todo", "fixme"].includes(t))) add("info", "Comments", `HTML comment (${cm.tags.join(", ")})`, cm.text.slice(0, 120));
  }
  const inv = c.inventory;
  if (inv) {
    for (const f of inv.forms || []) {
      const tokenField = f.fields.some((x) => /csrf|xsrf|token|nonce|authenticity/i.test(x.name));
      if (f.method === "POST" && !tokenField) add("low", "Forms", `POST form without a CSRF-looking field`, f.action || "(same page)", "Candidate CSRF: check SameSite on the session cookie and replay cross-site.");
    }
    for (const s3 of inv.s3References || []) add("info", "Recon", "S3 bucket referenced", s3, "Passive only: check listing/ACL manually if in scope.");
    for (const m of inv.mixedContent || []) add("low", "Recon", "HTTP reference on an HTTPS page", m);
  }
  for (const t of c.technologies || []) {
    if (t.name === "jQuery" && /^(?:1\.|2\.|3\.[0-4]\.)/.test(t.version)) add("low", "Technology", `jQuery ${t.version} (known XSS CVEs before 3.5.0)`, t.evidence.join(", "), "CVE-2020-11022/11023: needs attacker HTML passed to jQuery DOM methods.");
    else if (t.version && t.version !== "not exposed") add("info", "Technology", `${t.name} ${t.version}`, t.evidence.join(", "), "Look up CVEs for this version.");
  }
  if (c.archive) {
    if (c.archive.interestingFiles.length) add("info", "Archive", `${c.archive.interestingFiles.length} archived interesting files (.json/.bak/.sql/...)`, c.archive.interestingFiles.slice(0, 3).map((u) => u.url).join("  "), "Check which still respond.");
    if (c.archive.sensitivePaths.length) add("info", "Archive", `${c.archive.sensitivePaths.length} archived admin/api/debug paths`, c.archive.sensitivePaths.slice(0, 3).map((u) => u.url).join("  "));
  }
  return out.sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || a.area.localeCompare(b.area));
}
