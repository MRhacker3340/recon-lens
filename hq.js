export async function hqRequest(connection, path, options = {}, timeoutMs = 10_000) {
  let response;
  try {
    response = await fetch(`${connection.origin}${path}`, {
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
