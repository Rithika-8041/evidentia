import { vi } from "vitest";

/** Records where pages navigate to. */
export const push = vi.fn();

type Reply = unknown | ((init?: RequestInit) => unknown);
/** Serve canned API replies by "METHOD /path". Anything unexpected fails the test with a 404. */
export function mockApi(routes: Record<string, Reply>) {
  const mock = vi.fn(async (url: string, init?: RequestInit) => {
    const key = `${init?.method ?? "GET"} ${url.replace("/api/v1", "")}`;
    if (!(key in routes)) return new Response(JSON.stringify({ detail: `no route ${key}` }), { status: 404 });
    const route = routes[key];
    const body = typeof route === "function" ? route(init) : route;
    return body instanceof Response ? body : new Response(JSON.stringify(body), { status: 200 });
  });
  vi.stubGlobal("fetch", mock);
  return mock;
}
export const event = (n: number, extra = {}) => ({
  id: n, event_id: `EVT-0000${n}`, timestamp: `2026-03-02T09:0${n}:00Z`, username: "ana.garrow", source_ip: "203.0.113.5", destination_ip: null,
  event_type: "login", resource: "/auth/sso", status: "failure", host: null, normalisation_notes: [], role: "alerted", score: 0.9, alerts: [], ...extra,
});
export const dataset = {
  id: 1, name: "Test log", kind: "auth_events", source: "synthetic", filename: null, sha256: null, raw_count: 10, event_count: 10, duplicate_count: 0,
  rejected_count: 0, has_ground_truth: true, created_at: "2026-03-02T09:00:00Z", created_by: "x", latest_runs: { baseline: 1, evidentia: 2 },
  quality: { column_mapping: {}, withheld_label_columns: [], rejected_examples: [] },
};
