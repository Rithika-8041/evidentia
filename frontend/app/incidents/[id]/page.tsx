"use client";
import Link from "next/link";
import { use, useState } from "react";
import type { IncidentDetail, Severity } from "@/types";
import { AssistantPanel, Statements } from "@/components/AssistantPanel";
import { EventDrawer } from "@/components/EventDrawer";
import { EvidenceTimeline } from "@/components/EvidenceTimeline";
import { Button, EngineTag, ErrorNote, Loading, Panel, SEVERITIES, SeverityTag, StatusText, Table } from "@/components/ui";
import { useAction, useApi } from "@/hooks/useApi";
import { api } from "@/services/api";
import { dateTime, duration, plural, sentence, words } from "@/services/format";

const STATUSES = ["open", "investigating", "needs_information", "closed_benign", "closed_escalated"];

export default function IncidentPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const { data: i, error, reload } = useApi<IncidentDetail>(`/incidents/${encodeURIComponent(id)}`);
  const [selected, setSelected] = useState<number | null>(null);
  const [open, setOpen] = useState<number | null>(null);
  const [filter, setFilter] = useState({ type: "", severity: "", from: "", to: "" });
  const [note, setNote] = useState("");
  const [saved, setSaved] = useState<number | null>(null);
  const { busy, error: actionError, run } = useAction();
  if (error) return <ErrorNote>{error}</ErrorNote>;
  if (!i) return <Loading what="Loading incident" />;

  const byId = new Map(i.events.map((e) => [e.event_id, e.id]));
  const openByName = (name: string) => { const pk = byId.get(name); if (pk) setOpen(pk); };
  const top = (alerts: { severity: Severity }[]) => SEVERITIES.find((s) => alerts.some((a) => a.severity === s));
  const utc = (local: string) => +new Date(`${local}Z`);
  const events = i.events.filter((e) => (!filter.type || e.event_type === filter.type) && (!filter.severity || top(e.alerts) === filter.severity)
    && (!filter.from || +new Date(e.timestamp) >= utc(filter.from)) && (!filter.to || +new Date(e.timestamp) <= utc(filter.to)));
  const links = selected ? i.links.filter((l) => l.source_pk === selected || l.target_pk === selected) : i.links;
  const current = i.events.find((e) => e.id === selected);
  const report = (format: string) => run(format, async () => { const r = await api.post<{ id: number }>(`/incidents/${i.id}/reports`); setSaved(r.id); await api.download(`/reports/${r.id}/download?format=${format}`); });

  return (
    <>
      <p className="mb-2 text-sm"><Link href="/incidents" className="text-link underline">All incidents</Link></p>
      <header className="mb-5 flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1>{i.title}</h1>
          <p className="mt-2 flex flex-wrap items-center gap-x-5 gap-y-1 text-sm"><SeverityTag value={i.severity} /><span className="id">{i.incident_id}</span><EngineTag engine={i.engine} />{i.confidence !== null && <span className="num">Confidence {i.confidence.toFixed(2)}</span>}<span className="num text-soft">{dateTime(i.started_at)} UTC, {plural(i.event_count, "event")} in {duration(i.started_at, i.ended_at)}</span></p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-2 text-sm text-soft">Status<select value={i.status} disabled={!!busy} onChange={(e) => { const status = e.target.value; run("status", async () => { await api.patch(`/incidents/${i.id}`, { status }); reload(); }); }}>{STATUSES.map((s) => <option key={s} value={s}>{sentence(s)}</option>)}</select></label>
          <Button kind="primary" busy={busy === "pdf"} disabled={!!busy} onClick={() => report("pdf")}>{busy === "pdf" ? "Creating report" : "PDF report"}</Button><Button busy={busy === "json"} disabled={!!busy} onClick={() => report("json")}>JSON report</Button>
        </div>
      </header>
      <ErrorNote>{actionError}</ErrorNote>
      {saved && <p role="status" className="mb-4 text-sm text-ok">Report {saved} was created and downloaded. It is also listed under Reports.</p>}
      {i.suppressed && <p className="mb-5 rounded border border-line bg-navy px-4 py-3">The engine reviewed this group and did not raise it as an incident. {i.reasons.at(-1)}</p>}

      <Panel title="Timeline" aside="Real time scale, UTC. Select an event to see its links."><EvidenceTimeline events={i.events} links={i.links} selected={selected} onSelect={(pk) => setSelected(pk === selected ? null : pk)} />
        {current && <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-2 rounded bg-raised px-4 py-3 text-sm"><span className="id">{current.event_id}</span><span>{current.username}: {words(current.event_type)} <StatusText value={current.status} /> {current.resource && `on ${current.resource}`}</span><span className="text-soft">{plural(links.length, "link")}</span><Button onClick={() => setOpen(current.id)}>Open original record</Button><button type="button" className="text-soft underline" onClick={() => setSelected(null)}>Clear selection</button></div>}
      </Panel>

      <div className="mt-5 grid items-start gap-5 xl:grid-cols-[1.35fr_1fr]">
        <div className="space-y-5">
          <Panel title="What the records show"><Statements title="Observed facts" items={i.facts} onOpen={openByName} /><div className="mt-5 border-l-2 border-warn pl-4"><Statements title="Possible interpretations" items={i.interpretations} onOpen={openByName} /></div>
            <div className="mt-5"><h3>Not known</h3><ul className="mt-1 list-disc space-y-1 pl-5 text-soft">{i.unknowns.map((u) => <li key={u}>{u}</li>)}</ul></div></Panel>
          <Panel title="Ask the assistant"><AssistantPanel incidentPk={i.id} suggestions={i.suggested_questions} onOpenEvent={setOpen} /></Panel>
        </div>
        <div className="space-y-5">
          <Panel title="Involved"><dl className="space-y-3 text-sm">{([["Accounts", i.accounts], ["Source addresses", i.ips], ["Devices", i.hosts], ["Resources", i.resources]] as const).map(([k, v]) => <div key={k}><dt className="text-soft">{k}</dt><dd className={k === "Source addresses" ? "font-mono text-[13px]" : ""}>{v.join(", ") || "none recorded"}</dd></div>)}</dl></Panel>
          <Panel title="Why it was flagged"><ul className="space-y-1.5 text-sm">{i.reasons.map((r) => <li key={r}>{r}</li>)}</ul></Panel>
          <Panel title="Suggested next steps"><ol className="list-decimal space-y-1.5 pl-5 text-sm">{i.next_steps.map((s) => <li key={s}>{s}</li>)}</ol></Panel>
          <Panel title="Notes">
            <form onSubmit={(e) => { e.preventDefault(); run("note", async () => { await api.post(`/incidents/${i.id}/notes`, { body: note }); setNote(""); reload(); }); }}>
              <label htmlFor="note" className="sr-only">New note</label><textarea id="note" rows={2} maxLength={5000} className="w-full text-sm" placeholder="What did you check, and what did you find?" value={note} onChange={(e) => setNote(e.target.value)} /><Button type="submit" className="mt-2" busy={busy === "note"} disabled={!note.trim()}>Add note</Button>
            </form>
            {i.notes.map((n) => <div key={n.id} className="mt-3 border-t border-line pt-2 text-sm"><p className="whitespace-pre-wrap">{n.body}</p><p className="text-[13px] text-soft">{n.author}, {dateTime(n.created_at)} UTC</p></div>)}
          </Panel>
        </div>
      </div>

      <Panel title="Why events were connected" className="mt-5" aside={selected ? `Links of ${current?.event_id}` : i.links.length ? "Strongest links first" : undefined}>
        {i.links.length ? <div className="max-h-96 overflow-y-auto"><Table label="Correlation links" head={["Events", "Score", "Shared evidence"]}>{links.map((l) => <tr key={l.id}><td className="whitespace-nowrap"><button type="button" className="id text-link underline" onClick={() => setOpen(l.source_pk)}>{l.source_event}</button> and <button type="button" className="id text-link underline" onClick={() => setOpen(l.target_pk)}>{l.target_event}</button></td><td className="num">{l.score.toFixed(2)}</td><td>{l.explanation}<br /><span className="num text-[13px] text-soft">{Object.entries(l.factors).map(([k, v]) => `${words(k).replace("same ip", "same address")} ${v > 0 ? "+" : ""}${v.toFixed(2)}`).join(", ")}</span></td></tr>)}</Table></div>
          : <p className="text-soft">{i.engine === "baseline" ? "The baseline groups alerts that share an entity and fall within a time window. It does not score relationships between events." : "This group has a single event, so there is nothing to connect."}</p>}
      </Panel>

      <Panel title="Events" className="mt-5" aside={`${events.length} of ${i.events.length}`}>
        <div className="mb-3 flex flex-wrap items-center gap-2 text-sm">
          <select aria-label="Event type" value={filter.type} onChange={(e) => setFilter({ ...filter, type: e.target.value })}><option value="">All types</option>{[...new Set(i.events.map((e) => e.event_type))].map((t) => <option key={t} value={t}>{words(t)}</option>)}</select>
          <select aria-label="Alert severity" value={filter.severity} onChange={(e) => setFilter({ ...filter, severity: e.target.value })}><option value="">All severities</option>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select>
          <label className="flex items-center gap-1.5 text-soft">From<input type="datetime-local" step={1} value={filter.from} onChange={(e) => setFilter({ ...filter, from: e.target.value })} /></label><label className="flex items-center gap-1.5 text-soft">to<input type="datetime-local" step={1} value={filter.to} onChange={(e) => setFilter({ ...filter, to: e.target.value })} /></label><span className="text-soft">UTC</span>
        </div>
        <Table label="Incident events" head={["Event", "Time (UTC)", "Account", "Source", "Activity", "Resource", "Severity", "Why flagged"]}>
          {events.map((e) => <tr key={e.id} className={e.id === selected ? "bg-navy" : ""}><td><button type="button" className="id text-link underline" onClick={() => setOpen(e.id)}>{e.event_id}</button></td><td className="num whitespace-nowrap">{dateTime(e.timestamp)}</td><td>{e.username ?? "–"}</td><td className="id">{e.source_ip ?? "–"}</td><td className="whitespace-nowrap">{words(e.event_type)} <StatusText value={e.status} /></td><td>{e.resource ?? "–"}</td><td>{top(e.alerts) ? <SeverityTag value={top(e.alerts)!} /> : "–"}</td><td className="min-w-72 text-soft">{e.alerts.map((a) => a.explanation).join(" ") || "Context: linked to a flagged event, not flagged itself."}</td></tr>)}
        </Table>
        {!events.length && <p className="py-4 text-soft">No events match these filters.</p>}
      </Panel>
      {open && <EventDrawer key={open} pk={open} onClose={() => setOpen(null)} />}
    </>
  );
}
