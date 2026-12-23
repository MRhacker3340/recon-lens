// Page-world recorder for the two-account test. Injected only while recording; sends the page's own GET requests to bridge.js.
(() => {
  if (window.__reconLensNet) return;
  window.__reconLensNet = true;
  const MAX_BODY = 300_000;
  const emit = (data) => document.dispatchEvent(new CustomEvent("recon-lens-event", { detail: JSON.stringify({ kind: "net", ...data }) }));
  const textual = (type) => /json|text\/(?:html|plain|xml)|application\/xml/i.test(type || "");

  const realFetch = window.fetch;
  window.fetch = async function fetch(input, init) {
    const response = await realFetch.apply(this, arguments);
    try {
      const request = input instanceof Request ? input : null;
      const method = String(init?.method || request?.method || "GET").toUpperCase();
      const headers = Object.fromEntries(new Headers(init?.headers || request?.headers || {}));
      const url = new URL(request ? request.url : input, document.baseURI).href;
      const credentials = init?.credentials || request?.credentials || "same-origin";
      if (method === "GET" && textual(response.headers.get("content-type"))) {
        response.clone().text().then((body) => emit({ url, headers, credentials, status: response.status, body: body.slice(0, MAX_BODY) }), () => {});
      } else {
        emit({ url, headers, method });
      }
    } catch { /* never break the page */ }
    return response;
  };

  const { open, setRequestHeader, send } = XMLHttpRequest.prototype;
  const seen = new WeakMap();
  XMLHttpRequest.prototype.open = function (method, url) {
    try {
      seen.set(this, { method: String(method).toUpperCase(), url: new URL(url, document.baseURI).href, headers: {} });
    } catch { /* invalid URL: the real call reports it */ }
    return open.apply(this, arguments);
  };
  XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
    const entry = seen.get(this);
    if (entry) entry.headers[String(name).toLowerCase()] = String(value);
    return setRequestHeader.apply(this, arguments);
  };
  XMLHttpRequest.prototype.send = function () {
    const entry = seen.get(this);
    if (entry) {
      this.addEventListener("load", () => {
        try {
          const { method, url, headers } = entry;
          if (method !== "GET" || !textual(this.getResponseHeader("content-type")) || !["", "text", "json"].includes(this.responseType)) {
            emit({ url, headers, method });
            return;
          }
          const body = this.responseType === "json" ? JSON.stringify(this.response) : this.responseText;
          emit({ url, headers, credentials: this.withCredentials ? "include" : "same-origin", status: this.status, body: body.slice(0, MAX_BODY) });
        } catch { /* never break the page */ }
      }, { once: true });
    }
    return send.apply(this, arguments);
  };
})();
