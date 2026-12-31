/** Thin client for the Evidentia REST API. */
const BASE = "/api/v1";
const OFFLINE = "Evidentia's backend is not running. Start it again in Terminal, then reload this page.";

export class ApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

async function request(path: string, init: RequestInit = {}): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(BASE + path, init);
  } catch {
    throw new ApiError(OFFLINE, 0);
  }
  if (response.status === 401 && !path.startsWith("/auth/")) window.dispatchEvent(new Event("evidentia-signed-out"));
  if (!response.ok) {
    let message = OFFLINE;
    try {
      const { detail } = await response.json();
      if (typeof detail === "string") message = detail;
      else if (Array.isArray(detail)) message = detail.map((d) => `${d.loc?.at(-1)}: ${d.msg}`).join("; ");
    } catch {
      /* the body was not JSON, so keep the generic message */
    }
    throw new ApiError(message, response.status);
  }
  return response;
}

const json = async <T>(path: string, init?: RequestInit): Promise<T> => {
  const response = await request(path, init);
  return (response.status === 204 ? undefined : await response.json()) as T;
};
const withBody = (method: string) => <T>(path: string, body?: unknown) =>
  json<T>(path, { method, headers: { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });

export const api = {
  get: <T>(path: string) => json<T>(path),
  post: withBody("POST"),
  patch: withBody("PATCH"),
  remove: (path: string) => json<void>(path, { method: "DELETE" }),
  upload: <T>(path: string, file: File | File[]) => {
    const form = new FormData();
    if (Array.isArray(file)) file.forEach((f) => form.append("files", f));
    else form.append("file", file);
    return json<T>(path, { method: "POST", body: form });
  },
  async download(path: string) {
    const response = await request(path);
    const name = /filename="([^"]+)"/.exec(response.headers.get("Content-Disposition") ?? "")?.[1] ?? "report";
    const url = URL.createObjectURL(await response.blob());
    const link = Object.assign(document.createElement("a"), { href: url, download: name });
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
};
