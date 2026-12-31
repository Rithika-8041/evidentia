import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { AssistantPanel } from "@/components/AssistantPanel";
import { EventDrawer } from "@/components/EventDrawer";
import { EvidenceTimeline } from "@/components/EvidenceTimeline";
import { api } from "@/services/api";
import { dateTime, duration, plural, score } from "@/services/format";
import type { IncidentEvent, Link } from "@/types";
import { event, mockApi } from "./helpers";

test("formatting uses UTC and never turns an undefined score into zero", () => {
  expect(dateTime("2026-03-02T23:30:05+05:30")).toBe("02 Mar, 18:00:05");
  expect(score(null)).toBe("n/a");
  expect(score(0)).toBe("0.000");
  expect(plural(1, "event") + plural(1200, "event")).toBe("1 event1,200 events");
  expect(duration("2026-03-02T09:00:00Z", "2026-03-02T09:30:00Z")).toBe("30 min");
});

test("API errors carry the server's message", async () => {
  mockApi({ "GET /x": new Response(JSON.stringify({ detail: "Dataset not found." }), { status: 404 }) });
  await expect(api.get("/x")).rejects.toThrow("Dataset not found.");
  vi.stubGlobal("fetch", async () => { throw new TypeError(); });
  await expect(api.get("/x")).rejects.toThrow("backend is not running");
});

test("timeline shows one lane per account and selects by mouse and keyboard", async () => {
  const events = [event(1), event(2, { status: "success" }), event(3, { username: "bo.lee" })] as unknown as IncidentEvent[];
  const links = [{ id: 1, source_pk: 1, target_pk: 2 }] as Link[];
  const pick = vi.fn();
  const { container } = render(<EvidenceTimeline events={events} links={links} selected={null} onSelect={pick} />);
  expect(screen.getByText("ana.garrow")).toBeInTheDocument();
  expect(screen.getByText("bo.lee")).toBeInTheDocument();
  expect(container.querySelectorAll("path")).toHaveLength(1);
  await userEvent.click(screen.getByRole("button", { name: /EVT-00002/ }));
  screen.getByRole("button", { name: /EVT-00003/ }).focus();
  await userEvent.keyboard("{Enter}");
  expect(pick.mock.calls.flat()).toEqual([2, 3]);
});

test("assistant separates facts from interpretations and opens cited events", async () => {
  mockApi({ "POST /assistant/ask": { question: "Why?", lead: "Flagged for two signals.", facts: [{ text: "Four failures.", events: ["EVT-00001"] }],
    interpretations: [{ text: "May be guessing.", events: [] }], unknowns: ["Who typed it."], next_steps: [], provider: "evidence_rules", fallback_reason: "No language model is configured.",
    verification: { removed_statements: 0, reasons: [] }, citations: [{ event_id: "EVT-00001", event_pk: 41, summary: "", in_incident: true }] } });
  const open = vi.fn();
  render(<AssistantPanel incidentPk={7} suggestions={["Why?"]} onOpenEvent={open} />);
  await userEvent.click(screen.getByRole("button", { name: "Why?" }));
  const article = await screen.findByRole("article");
  for (const text of ["Facts in the records", "Possible interpretations", "Not known from this evidence", "No language model is configured."]) expect(within(article).getByText(text)).toBeInTheDocument();
  await userEvent.click(within(article).getByRole("button", { name: "EVT-00001" }));
  expect(open).toHaveBeenCalledWith(41);
});

test("event details show the original record, or say why not", async () => {
  mockApi({ "GET /events/1": { ...event(1), original: { row_number: 4, content: { User: "Ana" }, source_file: "log.csv", file_sha256: null }, original_restricted: false, findings: [] },
    "GET /events/2": { ...event(2), original: null, original_restricted: true, findings: [] } });
  const { unmount } = render(<EventDrawer pk={1} onClose={() => {}} />);
  await waitFor(() => expect(screen.getByText(/"User": "Ana"/)).toBeInTheDocument());
  expect(screen.getByText(/Row 4 of log.csv/)).toBeInTheDocument();
  unmount();
  render(<EventDrawer pk={2} onClose={() => {}} />);
  expect(await screen.findByText(/can't open original records/)).toBeInTheDocument();
});
