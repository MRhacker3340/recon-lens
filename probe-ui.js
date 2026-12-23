// The two tests that send probes, each on its own button: the character test and the Supabase check.
import { sanitizeUrl, sensitiveParameter } from "./analyze.js";
import { looksRisky } from "./access.js";
import { analyzeSurvival, classifyTable, makeProbe, TEST_CHARS } from "./probe.js";

const MAX_PARAMS = 15;
const MAX_TABLES = 40;
const GAP_MS = 500;
const MAX_PAGE_BYTES = 3_000_000;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export function setupProbes({ api, byId, bindAction, activeTab, collected, setStatus, addGroup, clear, readLimitedResponse, fetchPolicies, pageOf, getSupabase }) {
  const REQUEST = { credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer" };

  async function testCharacters() {
    const tab = activeTab();
    const page = new URL(tab.url);
    page.hash = "";
    const typed = byId("chars-names").value.split(/[\s,&]+/).filter(Boolean);
    const all = [...new Set(typed.length ? typed : page.searchParams.keys())];
    const names = all.filter((name) => !sensitiveParameter(name)).slice(0, MAX_PARAMS);
    if (!names.length) throw new Error("No parameters to test: the address has none. Type the names above, such as q, search.");
    // Tokens in the address are not sent along.
    for (const name of [...page.searchParams.keys()]) if (sensitiveParameter(name)) page.searchParams.delete(name);
    if (looksRisky(page.href)) throw new Error("This address looks like it changes something (logout, delete, confirm…), so nothing was sent. Test it by hand.");
    if (!await api.permissions.request({ origins: [`${page.origin}/*`] })) throw new Error("Site access was not granted; nothing was sent.");
    await fetchPolicies(tab).catch(() => {});
    const rows = [];
    for (const [index, param] of names.entries()) {
      if (index) await sleep(GAP_MS);
      setStatus("chars-status", `Testing ${index + 1} of ${names.length} · ${param}…`);
      const probe = makeProbe(Math.random().toString(36).slice(2, 7).padEnd(5, "0"));
      const url = new URL(page);
      url.searchParams.set(param, probe.value);
      const row = { param, page: pageOf(tab.url), url: sanitizeUrl(page.origin + page.pathname), hits: [], note: "" };
      rows.push(row);
      try {
        const response = await fetch(url.href, { ...REQUEST, method: "GET", redirect: "follow", signal: AbortSignal.timeout(15_000) });
        const type = response.headers.get("content-type") || "";
        if (!response.ok) row.note = `not tested: the site answered HTTP ${response.status} (often a firewall)`;
        else if (response.url && new URL(response.url).pathname !== page.pathname) row.note = `not tested: sent on to ${new URL(response.url).pathname} (login needed?)`;
        else if (!/html/i.test(type)) row.note = `not tested: the answer is not HTML (${type.split(";")[0] || "no type"})`;
        else {
          row.hits = analyzeSurvival(await readLimitedResponse(response, MAX_PAGE_BYTES), probe);
          if (!row.hits.length) row.note = "the value is not in the server's answer";
          continue;
        }
        await response.body?.cancel().catch(() => {});
      } catch {
        row.note = "not tested: the request failed or timed out";
      }
    }
    collected.pageUrl = sanitizeUrl(tab.url);
    collected.survival = rows;
    const results = byId("chars-results");
    clear(results);
    addGroup(results, `RESULTS · ${rows.length}`, rows.flatMap((row) => (row.hits.length
      ? row.hits.map((hit) => `${hit.breaksOut ? "CAN BREAK OUT" : hit.note ? "CHECK BY HAND" : "no break-out seen"} · ${row.param} · ${hit.context} · ${TEST_CHARS.map((c) => `${c} ${hit.chars[c] || "?"}`).join("  ")}${hit.note ? ` · ${hit.note}` : ""}`)
      : [`${row.param} · ${row.note}`])));
    const open = rows.filter((row) => row.hits.some((hit) => hit.breaksOut)).length;
    const skipped = all.length - names.length;
    setStatus("chars-status", `Sent ${names.length} request(s), logged out. ${open} parameter(s) can break out.${skipped ? ` ${skipped} not tested (sensitive name or over the limit).` : ""}`, open ? "warn" : "good");
  }

  async function checkSupabase() {
    const target = getSupabase();
    const tables = (collected.supabase?.tables || []).slice(0, MAX_TABLES);
    if (!target) throw new Error("No Supabase project with a public key was found. Scan the page first.");
    if (!tables.length) throw new Error("No table names were found in the site's code.");
    if (!byId("supabase-allowed").checked) throw new Error("Tick the box first: this contacts the project's database.");
    if (!await api.permissions.request({ origins: [`${new URL(target.project).origin}/*`] })) throw new Error("Access was not granted; nothing was sent.");
    const rows = [];
    for (const [index, table] of tables.entries()) {
      if (index) await sleep(GAP_MS / 2);
      setStatus("supabase-status", `Checking ${index + 1} of ${tables.length}…`);
      try {
        // HEAD: the server says whether a row is visible, and sends no data.
        const response = await fetch(`${target.project}/rest/v1/${encodeURIComponent(table)}?select=*&limit=1`, {
          ...REQUEST, method: "HEAD", redirect: "error", headers: target.headers, signal: AbortSignal.timeout(15_000),
        });
        rows.push({ project: target.project, table, ...classifyTable(response.status, response.headers.get("content-range")) });
      } catch {
        rows.push({ project: target.project, table, verdict: "unknown", text: "not tested: the request failed" });
      }
    }
    collected.supabaseResults = rows;
    const results = byId("supabase-results");
    clear(results);
    addGroup(results, `TABLES · ${rows.length}`, [...rows].sort((a, b) => (b.verdict === "open") - (a.verdict === "open")).map((row) => `${row.table} · ${row.text}`));
    const open = rows.filter((row) => row.verdict === "open").length;
    setStatus("supabase-status", `Checked ${rows.length} table(s) without login; no rows were downloaded. ${open} show rows.`, open ? "warn" : "good");
  }

  let allowedFor = "";
  function refresh() {
    const found = collected.supabase;
    // The tick is a promise about one project on one site.
    const now = `${collected.pageUrl ? new URL(collected.pageUrl).origin : ""}|${found?.projects.join() || ""}`;
    if (now !== allowedFor) byId("supabase-allowed").checked = false;
    allowedFor = now;
    byId("supabase-info").textContent = !found ? "Nothing found yet. Scan page looks for a Supabase project in the site's code."
      : !found.publicKeyFound ? `Found ${found.projects.join(", ")}, but no public key for it, so it cannot be checked.`
        : `Found ${getSupabase()?.project || found.projects[0]} and ${found.tables.length} table name(s). This sends ${Math.min(found.tables.length, MAX_TABLES)} HEAD request(s) to it.`;
    byId("supabase-button").disabled = !found?.publicKeyFound || !found.tables.length;
  }

  bindAction("chars-button", "chars-status", testCharacters);
  bindAction("supabase-button", "supabase-status", checkSupabase);
  refresh();
  return { refresh };
}
