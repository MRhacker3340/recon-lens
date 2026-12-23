// Isolated world: passes events from the page hooks to the side panel. The page can forge these, so the panel validates them.
(() => {
  const runtime = (globalThis.browser || globalThis.chrome).runtime;
  document.addEventListener("recon-lens-event", (event) => {
    if (typeof event.detail !== "string" || event.detail.length > 2_000_000) return;
    try {
      Promise.resolve(runtime.sendMessage({ reconLens: event.detail })).catch(() => {}); // panel closed
    } catch { /* extension was reloaded */ }
  });
})();
