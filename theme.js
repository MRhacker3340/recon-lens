// Light, dark or the system's choice; shared by the side panel and the DevTools tab.
const api = globalThis.browser || globalThis.chrome;
const KEY = "recon-lens-theme";
const LABELS = { "": "Theme: system", light: "Theme: light", dark: "Theme: dark" };

function apply(theme) {
  document.documentElement.style.colorScheme = theme || "light dark";
  const button = document.getElementById("theme-button");
  if (!button) return;
  button.textContent = { "": "◐", light: "☀", dark: "☾" }[theme];
  button.title = LABELS[theme];
  button.setAttribute("aria-label", `${LABELS[theme]}. Click to change`);
}

let theme = (await api.storage.local.get(KEY))[KEY];
if (!Object.hasOwn(LABELS, theme ?? "")) theme = "";
theme ??= "";
apply(theme);
document.getElementById("theme-button")?.addEventListener("click", async () => {
  theme = { "": "light", light: "dark", dark: "" }[theme];
  apply(theme);
  await api.storage.local.set({ [KEY]: theme });
});
