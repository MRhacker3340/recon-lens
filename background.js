const api = globalThis.browser || globalThis.chrome;

// Toolbar icon opens the side panel (Chrome) or toggles the sidebar (Firefox).
if (api.sidePanel?.setPanelBehavior) {
  api.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
} else if (api.sidebarAction?.toggle) {
  api.action.onClicked.addListener(() => { api.sidebarAction.toggle(); });
}
