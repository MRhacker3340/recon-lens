// Page-world watcher for one page load: reports when a value from the address bar reaches a risky place. Sends no payloads.
(() => {
  if (window.__reconLensDom) return;
  window.__reconLensDom = true;
  let events = 0;
  const emit = (data) => {
    if ((events += 1) <= 300) document.dispatchEvent(new CustomEvent("recon-lens-event", { detail: JSON.stringify({ kind: "dom", ...data }) }));
  };
  const caller = () => (new Error().stack || "").split("\n").slice(1)
    .map((line) => line.match(/(https?:\/\/[^\s)]+:\d+:\d+)/)?.[1]).find(Boolean) || "";

  // Source name -> value. Short or common values match by accident, so they are skipped.
  const sources = new Map();
  const addSource = (name, value) => {
    if (value && value.length >= 4 && !/^(?:true|false|null|none|default|\d{1,4})$/i.test(value)) sources.set(name, value);
  };
  const decode = (value) => { try { return decodeURIComponent(value); } catch { return value; } };
  for (const [name, value] of new URLSearchParams(location.search)) addSource(`?${name}`, value);
  const hash = decode(location.hash.slice(1));
  addSource("#hash", hash);
  if (/=/.test(hash)) for (const [name, value] of new URLSearchParams(hash.replace(/^[^?]*\?/, ""))) addSource(`#${name}`, value);
  addSource("window.name", window.name);

  const check = (sink, value, type = "html") => {
    try {
      const text = String(value);
      for (const [source, raw] of sources) {
        const at = text.indexOf(raw);
        if (at < 0 && !text.includes(encodeURIComponent(raw))) continue;
        const flow = { source, sink, type, at: caller() };
        if (type === "request") {
          const url = new URL(text, document.baseURI);
          // Unencoded, or in the path: "../" in the source could change which endpoint is called.
          flow.inPath = decode(url.pathname).includes(raw);
          flow.encoded = at < 0;
        }
        if (type === "url") {
          const absolute = (value) => { try { return new URL(value, document.baseURI).href; } catch { return ""; } };
          flow.wholeUrl = text.startsWith(raw) || (absolute(raw) !== "" && absolute(raw) === absolute(text));
        }
        emit({ flow });
      }
    } catch { /* never break the page */ }
  };

  const setter = (proto, name, sink, type) => {
    const real = Object.getOwnPropertyDescriptor(proto, name);
    if (!real?.set) return;
    Object.defineProperty(proto, name, { ...real, set(value) { check(sink, value, type); return real.set.call(this, value); } });
  };
  const method = (proto, name, sink, type, pick = (args) => args[0]) => {
    const real = proto?.[name];
    if (typeof real !== "function") return;
    proto[name] = function () { check(sink, pick(arguments), type); return real.apply(this, arguments); };
  };
  setter(Element.prototype, "innerHTML", "innerHTML");
  setter(Element.prototype, "outerHTML", "outerHTML");
  setter(ShadowRoot.prototype, "innerHTML", "innerHTML (shadow)");
  setter(HTMLIFrameElement.prototype, "srcdoc", "iframe srcdoc");
  setter(HTMLIFrameElement.prototype, "src", "iframe src", "url");
  setter(HTMLScriptElement.prototype, "src", "script src", "url");
  setter(HTMLAnchorElement.prototype, "href", "link href", "url");
  method(Element.prototype, "insertAdjacentHTML", "insertAdjacentHTML", "html", (args) => args[1]);
  method(Element.prototype, "setHTMLUnsafe", "setHTMLUnsafe");
  const attribute = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function (name, value) {
    const lower = String(name).toLowerCase();
    if (lower === "srcdoc") check("iframe srcdoc", value);
    else if (["href", "src", "action", "formaction"].includes(lower)) check(`${{ A: "link", IFRAME: "iframe", SCRIPT: "script", FORM: "form" }[this.tagName] || this.tagName.toLowerCase()} ${lower}`, value, "url");
    return attribute.apply(this, arguments);
  };
  // location itself cannot be wrapped; the Navigation API reports where the page is about to go. (javascript: addresses are not reported.)
  window.navigation?.addEventListener("navigate", (event) => {
    if (event.navigationType !== "reload" && event.navigationType !== "traverse") check("page address (location)", event.destination.url, "url");
  });
  method(Range.prototype, "createContextualFragment", "createContextualFragment");
  method(Document.prototype, "write", "document.write", "html", (args) => [...args].join(""));
  method(Document.prototype, "writeln", "document.write", "html", (args) => [...args].join(""));
  for (const timer of ["setTimeout", "setInterval"]) {
    const real = window[timer];
    window[timer] = function (handler) { if (typeof handler === "string") check(`${timer} (string)`, handler, "script"); return real.apply(this, arguments); };
  }
  method(window, "fetch", "fetch", "request", (args) => (args[0] instanceof Request ? args[0].url : args[0]));
  method(XMLHttpRequest.prototype, "open", "XMLHttpRequest", "request", (args) => args[1]);
  method(Navigator.prototype, "sendBeacon", "sendBeacon", "request");
  // eval() and new Function() are left alone: wrapping them changes how the page's own code runs.

  const report = (handler) => {
    const code = Function.prototype.toString.call(typeof handler === "function" ? handler : handler.handleEvent);
    emit({ listener: { checksOrigin: /\.origin\b|\borigin\b|\.source\b/.test(code), native: /\{\s*\[native code\]\s*\}$/.test(code), code: code.slice(0, 300), at: caller() } });
  };
  const onmessage = Object.getOwnPropertyDescriptor(window, "onmessage");
  if (onmessage?.set && onmessage.configurable) {
    Object.defineProperty(window, "onmessage", { ...onmessage, set(handler) {
      try { if (handler) report(handler); } catch { /* never break the page */ }
      return onmessage.set.call(window, handler);
    } });
  }
  const listen = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (type, handler) {
    try {
      if (type === "message" && (this === window || this === undefined || this === null) && handler) {
        report(handler);
      }
    } catch { /* never break the page */ }
    return listen.apply(this, arguments);
  };
})();
