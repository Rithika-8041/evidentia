"use client";
import Link from "next/link";
import { useState } from "react";
import type { Engine, IncidentSummary, Run } from "@/types";
import { RunButtons } from "@/components/RunButtons";
import { Empty, EngineSwitch, ErrorNote, Loading, PageHeader, Panel, SEVERITIES, SeverityTag, Table } from "@/components/ui";
import { useApi } from "@/hooks/useApi";
import { useDataset } from "@/hooks/useDataset";
import { dateTime, duration, engineName, plural, words } from "@/services/format";

export default function IncidentsPage() {
  const { datasets, dataset } = useDataset();
  const [engine, setEngine] = useState<Engine>("evidentia");
  const [suppressed, setSuppressed] = useState(false);
  const [severity, setSeverity] = useState("");
  const [search, setSearch] = useState("");
  const auth = dataset?.kind === "auth_events";
  const { data, error, reload } = useApi<{ run: Run | null; items: IncidentSummary[] }>(auth ? `/incidents?dataset_id=${dataset.id}&engine=${engine}&suppressed=${suppressed}` : null);
  if (!datasets) return <Loading />;
  if (!auth) return <><PageHeader title="Incident Investigation" /><Empty title="Choose an event log" href="/data" action="Open the Data Explorer">Incidents come from running an engine on an authentication or file-access log.</Empty></>;
  const q = search.toLowerCase();
  const items = data?.items.filter((i) => (!severity || i.severity === severity) && (!q || [i.title, i.incident_id, ...i.accounts, ...i.ips].some((x) => x.toLowerCase().includes(q))));
  return (
    <>
      <PageHeader title="Incident Investigation" actions={<><EngineSwitch value={engine} onChange={setEngine} /><RunButtons onDone={reload} /></>}>Groups of related events that an engine considers worth a look. An incident is a lead, not a confirmed attack.</PageHeader>
      <ErrorNote>{error}</ErrorNote>
      {data && !data.run && <Empty title={`${engineName[engine]} has not analysed this dataset`}>Run it with the button above. It takes about a second for 2,000 events.</Empty>}
      {data?.run && <Panel>
        <div className="mb-4 flex flex-wrap items-center gap-2 text-sm">
          <div role="group" aria-label="Which groups" className="flex rounded border border-line p-0.5">{[false, true].map((s) => <button key={String(s)} type="button" aria-pressed={suppressed === s} onClick={() => setSuppressed(s)} className={`rounded-[3px] px-3 py-1 ${suppressed === s ? "bg-navy" : "text-soft"}`}>{s ? `Reviewed, not escalated (${data.run!.suppressed_count})` : `Incidents (${data.run!.incident_count})`}</button>)}</div>
          <select aria-label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value)}><option value="">All severities</option>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select>
          <input aria-label="Search incidents" className="w-64" placeholder="Account, address or incident ID" value={search} onChange={(e) => setSearch(e.target.value)} />
        </div>
        {suppressed && <p className="mb-3 max-w-[80ch] text-sm text-soft">The engine saw these signals and judged them too weak to raise. They stay visible so that a wrong call can be found.</p>}
        <Table label="Incidents" head={["Severity", "Incident", "Accounts", "Source addresses", "Started (UTC)", "Lasted", "Events", "Status"]}>
          {items?.map((i) => <tr key={i.id}><td><SeverityTag value={i.severity} /></td><td><Link href={`/incidents/${i.id}`} className="text-link underline">{i.title}</Link><br /><span className="id text-soft">{i.incident_id}</span></td><td>{i.accounts.slice(0, 2).join(", ")}{i.accounts.length > 2 && ` and ${i.accounts.length - 2} more`}</td><td className="font-mono text-[13px]">{i.ips.slice(0, 2).join(", ") || "–"}{i.ips.length > 2 && ` +${i.ips.length - 2}`}</td><td className="num whitespace-nowrap">{dateTime(i.started_at)}</td><td className="num whitespace-nowrap">{duration(i.started_at, i.ended_at)}</td><td className="num">{i.event_count}</td><td>{words(i.status)}</td></tr>)}
        </Table>
        {items?.length === 0 && <p className="py-4 text-soft">{data.items.length ? "Nothing matches these filters." : suppressed ? "The engine escalated everything it grouped." : "No incidents were found."}</p>}
        <p className="mt-3 text-[13px] text-soft">{plural(items?.length ?? 0, "group")} shown, from run {data.run.id}.</p>
      </Panel>}
    </>
  );
}
