import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Suspense, type ReactNode } from "react";
import { expect, test } from "vitest";
import ComparePage from "@/app/compare/page";
import DashboardPage from "@/app/dashboard/page";
import ReportPage from "@/app/report/[id]/page";
import UploadPage from "@/app/page";
import { Frame } from "@/components/Frame";
import { Shell } from "@/components/Shell";
import { DatasetProvider } from "@/hooks/useDataset";
import { dataset, mockApi, push } from "./helpers";

const show = (page: ReactNode) => render(<DatasetProvider><Shell>{page}</Shell></DatasetProvider>);
const board = (run: boolean) => ({ dataset, engine: "evidentia", run: run ? { id: 2, processing_ms: 12 } : null, total_events: 10, normal_events: run ? 7 : null, suspicious_events: run ? 3 : null,
  incidents: run ? 1 : null, alerts_by_severity: run ? { critical: 0, high: 2, medium: 1, low: 0 } : null, incidents_by_severity: run ? { critical: 0, high: 1, medium: 0, low: 0 } : null, recent: [], activity: [{ day: "2026-03-02", events: 10, suspicious: run ? 3 : null }] });

test("an empty installation points to adding data", async () => {
  mockApi({ "GET /datasets": [] });
  show(<DashboardPage />);
  expect(await screen.findByRole("link", { name: "Generate or upload a dataset" })).toHaveAttribute("href", "/data");
});

test("before a run the dashboard shows dashes, afterwards the results", async () => {
  let ran = false;
  const mock = mockApi({ "GET /datasets": () => [{ ...dataset, latest_runs: ran ? { evidentia: 2 } : {} }], "GET /datasets/1/dashboard?engine=evidentia": () => board(ran), "POST /runs": () => { ran = true; return {}; } });
  show(<DashboardPage />);
  expect(await screen.findByText(/has not analysed this dataset yet/)).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Run Evidentia" }));
  expect(await screen.findByText("7")).toBeInTheDocument();
  const body = mock.mock.calls.find(([, init]) => init?.method === "POST")![1]!.body as string;
  expect(JSON.parse(body)).toEqual({ dataset_id: 1, engine: "evidentia" });
});

test("comparison without labels shows counts and explains the missing scores", async () => {
  const engine = (n: number) => ({ run_id: n, alerts: n * 10, alerted_events: 5, incidents: n, suppressed: 0, processing_ms: 5, stage_ms: {}, metrics: null, incident_list: [] });
  mockApi({ "GET /datasets": [dataset], "GET /comparison/1?iou=0.5": { dataset_name: "Test log", input_hash: "abcdef1234567890", event_count: 10, labelled_events: 0, iou_threshold: 0.5,
    engines: { baseline: engine(1), evidentia: engine(2) }, agreement: { both: 1, only_baseline: 0, only_evidentia: 0 }, event_differences: [] } });
  show(<ComparePage />);
  expect(await screen.findByText(/no ground-truth labels/)).toBeInTheDocument();
  expect(screen.queryByText("Event F1")).not.toBeInTheDocument();
  expect(screen.getByText(/abcdef123456/)).toBeInTheDocument();
});

test("a server error is shown to the user", async () => {
  mockApi({ "GET /datasets": new Response(JSON.stringify({ detail: "The database is not reachable." }), { status: 503 }) });
  show(<DashboardPage />);
  expect(await screen.findByRole("alert")).toHaveTextContent("The database is not reachable.");
});

const report = { id: 5, name: "auth.log", summary: "1 suspicious activity was found, 1 of them needs attention first.", created_at: "2026-03-02T09:00:00Z", created_by: "x", severities: { critical: 1, high: 0, medium: 0, low: 0 },
  events: 10, accounts: 1, incident_total: 1, not_escalated: 0, synthetic: false, period: { from: "2026-03-01T09:00:00Z", to: "2026-03-02T09:00:00Z" }, traffic: [], has_details: true, limitations: ["A person must check every finding."],
  files: [{ name: "auth.log", used: true, message: "10 events read." }, { name: "photo.png", used: false, message: "This file type is not supported." }],
  incidents: [{ id: 9, incident_id: "INC-1", title: "Repeated failed logins: dev", severity: "critical", started_at: "2026-03-02T09:00:00Z", ended_at: "2026-03-02T09:05:00Z", event_count: 1, accounts: ["dev"], ips: [],
    facts: [{ text: "1 event.", events: [] }, { text: "9 failed logins: dev (9).", events: [] }], interpretations: [{ kind: "concern", text: "May be guessing.", events: [] }, { kind: "alternative", text: "May be a typo.", events: [] }],
    unknowns: [], next_steps: ["Ask dev."], evidence: [{ event_id: "LINE-1", timestamp: "2026-03-02T09:00:00Z", username: "dev", source_ip: "203.0.113.5", event_type: "login", status: "failure", file: "auth.log", row: 1, original: { line_number: 1, line: "Failed password for dev from 203.0.113.5 port 1 (x+y)" }, why: null }] }] };

test("several files are uploaded together and the report opens", async () => {
  let sent: string[] = [];
  mockApi({ "GET /cases": [], "POST /cases": (init?: RequestInit) => { sent = (init!.body as FormData).getAll("files").map((f) => (f as File).name); return { id: 5 }; } });
  render(<UploadPage />);
  expect(await screen.findByRole("button", { name: "Create report" })).toBeDisabled();
  await userEvent.upload(screen.getByLabelText("Log files"), [new File(["a"], "auth.log"), new File(["b"], "events.csv")]);
  await userEvent.click(screen.getByRole("button", { name: "Create report" }));
  await waitFor(() => expect(push).toHaveBeenCalledWith("/report/5"));
  expect(sent).toEqual(["auth.log", "events.csv"]);
});

test("the report shows findings, both readings, original lines and unused files", async () => {
  mockApi({ "GET /cases/5": report });
  await act(async () => { render(<Suspense><ReportPage params={Promise.resolve({ id: "5" })} /></Suspense>); });
  expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent("1 suspicious activity");
  for (const text of ["May be guessing.", "May be a typo.", "Ask dev.", "auth.log, line 1"]) expect(screen.getByText(text)).toBeInTheDocument();
  const line = document.querySelector("code")!;
  expect(line.textContent).toBe("Failed password for dev from 203.0.113.5 port 1 (x+y)"); // marking must not change the original
  expect([...line.querySelectorAll("mark")].map((m) => m.textContent)).toEqual(["dev", "203.0.113.5"]);
  expect(screen.getByText(/Not used/)).toHaveTextContent("not supported");
});

test("the first visit creates an account, later visits ask for the password", async () => {
  let user: object | null = null;
  const mock = mockApi({ "GET /auth/status": () => ({ user, needs_setup: !user }), "POST /auth/setup": () => { user = { name: "rithika", role: "admin" }; return user; } });
  render(<Frame><p>inside</p></Frame>);
  expect(await screen.findByRole("heading", { name: "Create your account" })).toBeInTheDocument();
  expect(screen.queryByText("inside")).not.toBeInTheDocument();
  await userEvent.type(screen.getByLabelText("Username"), "rithika");
  await userEvent.type(screen.getByLabelText(/Password/), "a long password");
  await userEvent.click(screen.getByRole("button", { name: "Create account" }));
  expect(await screen.findByText("inside")).toBeInTheDocument();
  expect(within(screen.getByRole("banner")).getByText("rithika")).toBeInTheDocument();
  expect(mock.mock.calls.some(([url]) => url.includes("/datasets"))).toBe(false);
});
