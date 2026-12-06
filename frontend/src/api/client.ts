import type { CheckCategory, ScanStatus, ScanSummary } from "./types";

/** Fired when the server rejects the session, so the app can show the login screen. */
export const UNAUTHORIZED_EVENT = "panopticon:unauthorized";

export class HttpError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T | undefined> {
  let res: Response;
  try {
    // The session is an HttpOnly cookie; same-origin requests carry it automatically
    res = await fetch(path, { credentials: "same-origin", ...init });
  } catch {
    throw new Error("Can't reach the scanner. Check that the backend is running.");
  }
  if (!res.ok) {
    if (res.status === 401 && path !== "/api/login") {
      window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
    }
    const body = await res.json().catch(() => null);
    throw new HttpError(body?.detail ?? `Request failed with status ${res.status}.`, res.status);
  }
  if (res.status === 204) return undefined;
  return res.json() as Promise<T>;
}

/** For endpoints that always return a JSON body. */
async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  return (await request<T>(path, init)) as T;
}

export const api = {
  async login(username: string, password: string): Promise<void> {
    await request("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
  },
  async logout(): Promise<void> {
    await request("/api/logout", { method: "POST" });
  },
  me(): Promise<{ user: string }> {
    return requestJson("/api/me");
  },
  uploadApk(file: File): Promise<ScanStatus> {
    const form = new FormData();
    form.append("file", file);
    return requestJson("/api/scans", { method: "POST", body: form });
  },
  scanSample(name: string): Promise<ScanStatus> {
    return requestJson(`/api/samples/${encodeURIComponent(name)}/scan`, { method: "POST" });
  },
  listSamples(): Promise<string[]> {
    return requestJson("/api/samples");
  },
  listScans(limit = 20): Promise<ScanSummary[]> {
    return requestJson(`/api/scans?limit=${limit}`);
  },
  listChecks(): Promise<CheckCategory[]> {
    return requestJson("/api/checks");
  },
  health(): Promise<{ status: string }> {
    return requestJson("/api/health");
  },
  getScan(id: string): Promise<ScanStatus> {
    return requestJson(`/api/scans/${encodeURIComponent(id)}`);
  },
  /** Download URL for the server-rendered report (served as an attachment). */
  reportUrl(id: string, format: "pdf" | "html"): string {
    const base = `/api/scans/${encodeURIComponent(id)}/report.${format}`;
    return format === "html" ? `${base}?download=1` : base;
  },
};
