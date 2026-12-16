const api = globalThis.browser || globalThis.chrome;
api.devtools.panels.create("Recon Lens", "icons/icon-32.png", "panel.html");
