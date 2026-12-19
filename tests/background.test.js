import test from "node:test";
import assert from "node:assert/strict";

let openBehavior;
let clickListener;
globalThis.browser = {
  sidePanel: {
    setPanelBehavior(options) {
      openBehavior = options;
      return Promise.resolve();
    },
  },
  action: {
    onClicked: { addListener(listener) { clickListener = listener; } },
  },
};

await import("../background.js?background-test");

test("toolbar action opens the side panel without background tab listeners", () => {
  assert.deepEqual(openBehavior, { openPanelOnActionClick: true });
  assert.equal(clickListener, undefined);
});
