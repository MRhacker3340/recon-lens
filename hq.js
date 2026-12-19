function requestUrl(connection, path) {
  if (!connection || typeof connection.origin !== "string"
    || !/^hqext_[A-Za-z0-9_-]{20,}$/.test(connection.token || "")) {
    throw new TypeError("Invalid Kali HQ connection.");
  }

  let origin;
  try {
    origin = new URL(connection.origin);
  } catch {
    throw new TypeError("Invalid Kali HQ connection.");
  }
  if (origin.protocol !== "https:" || origin.origin !== connection.origin
    || origin.pathname !== "/" || origin.search || origin.hash || origin.username || origin.password) {
    throw new TypeError("Invalid Kali HQ connection.");
  }

  if (typeof path !== "string" || !path.startsWith("/") || path.startsWith("//") || path.includes("\\")) {
    throw new TypeError("Invalid Kali HQ request path.");
  }
  const url = new URL(path, `${origin.origin}/`);
  if (url.protocol !== "https:" || url.origin !== origin.origin || url.username || url.password) {
    throw new TypeError("Invalid Kali HQ request path.");
  }
  return url.href;
}

export async function hqRequest(connection, path, options = {}, timeoutMs = 10_000) {
  const url = requestUrl(connection, path);
  let response;
  try {
    response = await fetch(url, {
      method: options.method || "GET",
      body: options.body,
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      referrerPolicy: "no-referrer",
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        ...(options.headers || {}),
        Authorization: `Bearer ${connection.token}`,
      },
    });
  } catch {
    throw new Error("Kali HQ request failed; check the network and trust the HQ TLS certificate in this browser.");
  }
  const text = await response.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    const error = new Error(`Kali HQ returned a non-JSON response (HTTP ${response.status}).`);
    error.status = response.status;
    throw error;
  }
  if (!response.ok) {
    const error = new Error(data.error || `Kali HQ request failed (HTTP ${response.status}).`);
    error.status = response.status;
    throw error;
  }
  return data;
}
