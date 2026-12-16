import { badgeFor } from "./analyze.js";
import { hqRequest } from "./hq.js";

const api = globalThis.browser || globalThis.chrome;
const CACHE_TTL_MS = 10 * 60 * 1000;
const memoryCache = new Map();

async function getCachedStatus(host) {
  const memory = memoryCache.get(host);
  if (memory && memory.expiresAt > Date.now()) return memory.status;
  try {
    if (api.storage.session) {
      const saved = await api.storage.session.get(`pageInspectorScope:${host}`);
      const item = saved[`pageInspectorScope:${host}`];
      if (item?.expiresAt > Date.now()) {
        memoryCache.set(host, item);
        return item.status;
      }
    }
  } catch {
    // Firefox versions without storage.session use the in-memory cache.
  }
  return null;
}

async function cacheStatus(host, status) {
  const item = { status, expiresAt: Date.now() + CACHE_TTL_MS };
  memoryCache.set(host, item);
  try {
    if (api.storage.session) {
      await api.storage.session.set({ [`pageInspectorScope:${host}`]: item });
    }
  } catch {
    // The in-memory cache remains available if storage.session is unsupported.
  }
}

async function setBadge(tabId, status) {
  const badge = badgeFor(status);
  await Promise.all([
    api.action.setBadgeText({ tabId, text: badge.text }),
    api.action.setBadgeBackgroundColor({ tabId, color: badge.color }),
  ]);
}

async function clearBadge(tabId) {
  await api.action.setBadgeText({ tabId, text: "" });
}

export async function processTab(tabId, tabUrl) {
  if (!Number.isInteger(tabId)) return;
  let page;
  try {
    page = new URL(tabUrl);
  } catch {
    await clearBadge(tabId);
    return;
  }
  if (!["http:", "https:"].includes(page.protocol)) {
    await clearBadge(tabId);
    return;
  }
  const saved = await api.storage.local.get([
    "autoScopeBadge",
    "pageInspectorHQUrl",
    "pageInspectorHQToken",
  ]);
  if (!saved.autoScopeBadge || !saved.pageInspectorHQUrl || !saved.pageInspectorHQToken) return;

  let origin;
  try {
    const hq = new URL(saved.pageInspectorHQUrl);
    if (hq.protocol !== "https:" || hq.pathname !== "/" || hq.search || hq.hash || hq.username || hq.password) return;
    origin = hq.origin;
  } catch {
    return;
  }
  if (!/^hqext_[A-Za-z0-9_-]{20,}$/.test(saved.pageInspectorHQToken)) return;
  const permission = { origins: [`${origin}/*`] };
  if (!await api.permissions.contains(permission)) return;

  const host = page.hostname.toLowerCase();
  const cached = await getCachedStatus(host);
  if (cached) {
    await setBadge(tabId, cached);
    return;
  }
  try {
    const result = await hqRequest(
      { origin, token: saved.pageInspectorHQToken },
      `/api/ext/scope?host=${encodeURIComponent(host)}`,
      {},
      5_000,
    );
    const status = String(result.status || "unknown");
    await cacheStatus(host, status);
    await setBadge(tabId, status);
  } catch (error) {
    await clearBadge(tabId);
    if (Number.isInteger(error.status)) console.warn(String(error.status));
  }
}

// Toolbar icon opens the side panel (Chrome) or toggles the sidebar (Firefox).
if (api.sidePanel?.setPanelBehavior) {
  api.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
} else if (api.sidebarAction?.toggle) {
  api.action.onClicked.addListener(() => { api.sidebarAction.toggle(); });
}

api.tabs.onActivated.addListener(({ tabId }) => {
  void api.tabs.get(tabId).then((tab) => processTab(tabId, tab.url)).catch(() => clearBadge(tabId));
});
api.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete") void processTab(tabId, tab.url);
});
