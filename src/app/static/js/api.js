// JSON API client. Adds the CSRF token to every state-changing request.
let csrf = "";

export class ApiError extends Error {
  constructor(message, status, fields) {
    super(message);
    this.status = status;
    this.fields = fields || {};
  }
}

export function setCsrf(token) { csrf = token; }

export async function api(path, { method = "GET", body, signal } = {}) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET") headers["X-CSRF-Token"] = csrf;
  let response;
  try {
    response = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: "same-origin", signal });
  } catch (err) {
    if (err && err.name === "AbortError") throw new ApiError("Stopped.", 0);
    throw new ApiError("The application is not reachable. Is it still running?", 0);
  }
  if (response.status === 401) {
    window.location.assign("/login");
    throw new ApiError("Signed out.", 401);
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new ApiError(data.error || "Request failed.", response.status, data.fields);
  return data;
}

export function qs(params) {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) if (value) search.set(key, value);
  const text = search.toString();
  return text ? `?${text}` : "";
}

// Fetch a report and hand it to the browser as a file. Resolves with the file name.
export async function download(path) {
  let response;
  try {
    response = await fetch(path, { credentials: "same-origin" });
  } catch (err) {
    throw new ApiError("The application is not reachable. Is it still running?", 0);
  }
  if (response.status === 401) { window.location.assign("/login"); throw new ApiError("Signed out.", 401); }
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw new ApiError(data.error || "The report could not be created.", response.status);
  }
  const match = /filename="([^"]+)"/.exec(response.headers.get("Content-Disposition") || "");
  const name = match ? match[1] : path.split("/").pop();
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
  return name;
}
