"use client";
import { useRef, useState } from "react";
import type { Dataset, EventPage } from "@/types";
import { EventDrawer } from "@/components/EventDrawer";
import { FlowPanel } from "@/components/FlowPanel";
import { GenerateForm } from "@/components/GenerateForm";
import { RunButtons } from "@/components/RunButtons";
import { Button, ErrorNote, Loading, PageHeader, Panel, StatusText, Table } from "@/components/ui";
import { useAction, useApi } from "@/hooks/useApi";
import { useDataset } from "@/hooks/useDataset";
import { api } from "@/services/api";
import { count, dateTime, plural, words } from "@/services/format";

function Quality({ d }: { d: Dataset }) {
  const q = d.quality, missing = Object.entries(q.missing_values ?? {});
  return (
    <div className="space-y-2 text-sm">
      <p>{plural(d.raw_count, "row")} received, {count(d.event_count)} processed, {count(d.duplicate_count)} duplicate, {count(d.rejected_count)} rejected.</p>
      {missing.length > 0 && <p className="text-soft">Missing values: {missing.map(([k, n]) => `${words(k)} (${n})`).join(", ")}.</p>}
      {q.rejected_examples.length > 0 && <ul className="list-disc pl-5 text-warn">{q.rejected_examples.slice(0, 5).map((r) => <li key={r.row}>Row {r.row}: {r.reason}</li>)}</ul>}
      {q.withheld_label_columns.length > 0 && d.has_ground_truth && <p className="text-soft">Answer columns kept away from both engines and used only for evaluation: <span className="id">{q.withheld_label_columns.join(", ")}</span>.</p>}
      {q.timezone_policy && <p className="text-soft">{q.timezone_policy}</p>}
    </div>
  );
}

function Events({ dataset }: { dataset: Dataset }) {
  const [filter, setFilter] = useState({ search: "", event_type: "", status: "" });
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<number | null>(null);
  const query = new URLSearchParams({ page: String(page), page_size: "25", ...Object.fromEntries(Object.entries(filter).filter(([, v]) => v)) });
  const { data, error, loading } = useApi<EventPage>(`/datasets/${dataset.id}/events?${query}`);
  const update = (patch: Partial<typeof filter>) => { setFilter({ ...filter, ...patch }); setPage(1); };
  const pages = Math.max(1, Math.ceil((data?.total ?? 0) / 25));
  return (
    <Panel title="Events" aside={data && plural(data.total, "event")}>
      <div className="mb-4 flex flex-wrap gap-2 text-sm">
        <input aria-label="Search events" className="w-72" maxLength={100} placeholder="Account, address, resource or event ID" value={filter.search} onChange={(e) => update({ search: e.target.value })} />
        <select aria-label="Event type" value={filter.event_type} onChange={(e) => update({ event_type: e.target.value })}><option value="">All types</option>{data?.event_types.map((t) => <option key={t} value={t}>{words(t)}</option>)}</select>
        <select aria-label="Status" value={filter.status} onChange={(e) => update({ status: e.target.value })}><option value="">All statuses</option>{data?.statuses.map((t) => <option key={t}>{t}</option>)}</select>
      </div>
      <ErrorNote>{error}</ErrorNote>{loading && <Loading />}
      {data && <Table label="Events" head={["Event", "Time (UTC)", "Account", "Source address", "Type", "Status", "Resource", "Device"]}>
        {data.items.map((e) => <tr key={e.id}><td><button type="button" className="id text-link underline" onClick={() => setOpen(e.id)}>{e.event_id}</button></td><td className="num whitespace-nowrap">{dateTime(e.timestamp)}</td><td>{e.username ?? "–"}</td><td className="id">{e.source_ip ?? "–"}</td><td>{words(e.event_type)}</td><td><StatusText value={e.status} /></td><td className="break-all">{e.resource ?? "–"}</td><td>{e.host ?? "–"}</td></tr>)}
      </Table>}
      {data?.total === 0 && <p className="py-4 text-soft">No events match. Clear a filter to see more.</p>}
      <div className="num mt-4 flex items-center gap-3 text-sm"><Button disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</Button><span>Page {page} of {pages}</span><Button disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</Button></div>
      {open && <EventDrawer key={open} pk={open} onClose={() => setOpen(null)} />}
    </Panel>
  );
}

export default function DataPage() {
  const { datasets, dataset, select, reload } = useDataset();
  const { busy, error, run } = useAction();
  const file = useRef<HTMLInputElement>(null);
  const created = (d: Dataset) => { select(d.id); reload(); };
  return (
    <>
      <PageHeader title="Data Explorer" actions={<RunButtons />}>Add a dataset, check how it was processed, and trace any event back to its original record.</PageHeader>
      <div className="mb-5 grid gap-5 xl:grid-cols-2">
        <Panel title="Generate a synthetic log"><GenerateForm onCreated={created} /></Panel>
        <Panel title="Upload a file">
          <p className="mb-3 text-sm text-soft">CSV or JSON, up to 25 MB and 50,000 rows. Event logs need a timestamp, event type and status, plus a username or source address. CIC-IDS2017 and UNSW-NB15 files are recognised by their columns.</p>
          <input ref={file} type="file" accept=".csv,.json" aria-label="Dataset file" className="w-full text-sm" onChange={(e) => { const f = e.target.files?.[0]; if (f) run("upload", async () => created(await api.upload<Dataset>("/datasets/upload", f))).finally(() => { if (file.current) file.current.value = ""; }); }} />
          {busy === "upload" && <Loading what="Validating and processing" />}<ErrorNote>{error}</ErrorNote>
          {dataset && <div className="mt-5 border-t border-line pt-4"><h3 className="mb-2">{dataset.name}</h3><Quality d={dataset} /></div>}
        </Panel>
      </div>
      {dataset?.kind === "auth_events" && <Events key={dataset.id} dataset={dataset} />}
      {dataset?.kind === "network_flow" && <FlowPanel key={dataset.id} dataset={dataset} />}
      {!!datasets?.length && <Panel title="Dataset history" className="mt-5">
        <Table label="Datasets" head={["Dataset", "Kind", "Added (UTC)", "Processed", "Duplicates", "Rejected", "Labels", ""]}>
          {datasets.map((d) => <tr key={d.id} className={d.id === dataset?.id ? "bg-navy/50" : ""}><td><button type="button" className="text-left text-link underline" onClick={() => select(d.id)}>#{d.id} {d.name}</button></td><td>{d.kind === "auth_events" ? "Event log" : "Network flow"}</td><td className="num whitespace-nowrap">{dateTime(d.created_at)}</td><td className="num">{count(d.event_count)}</td><td className="num">{d.duplicate_count}</td><td className="num">{d.rejected_count}</td><td>{d.has_ground_truth ? "Yes, hidden" : "No"}</td>
            <td><button type="button" className="text-crit underline" disabled={!!busy} onClick={() => { if (window.confirm(`Delete "${d.name}" with its runs, incidents, notes and reports? This can't be undone.`)) run("delete", async () => { await api.remove(`/datasets/${d.id}`); reload(); }); }}>Delete</button></td></tr>)}
        </Table>
      </Panel>}
    </>
  );
}
