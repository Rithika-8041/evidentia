"use client";
import Link from "next/link";
import { useState } from "react";
import type { Dashboard, Engine } from "@/types";
import { ActivityChart, SeverityChart } from "@/components/charts";
import { RunButtons } from "@/components/RunButtons";
import { EngineSwitch, Empty, ErrorNote, Loading, PageHeader, Panel, SEVERITIES, SeverityTag, Table } from "@/components/ui";
import { useApi } from "@/hooks/useApi";
import { useDataset } from "@/hooks/useDataset";
import { count, dateTime, duration, engineName, words } from "@/services/format";

export default function DashboardPage() {
  const { datasets, dataset } = useDataset();
  const [engine, setEngine] = useState<Engine>("evidentia");
  const auth = dataset?.kind === "auth_events";
  const { data: d, error, reload } = useApi<Dashboard>(auth ? `/datasets/${dataset.id}/dashboard?engine=${engine}` : null);
  if (!datasets) return <Loading />;
  if (!dataset) return <><PageHeader title="Dashboard" /><Empty title="Start with some data" href="/data" action="Generate or upload a dataset">Generate a synthetic log of about 2,000 events, or upload a CSV or JSON file. Every figure on this page is calculated from the dataset you choose.</Empty></>;
  if (!auth) return <><PageHeader title="Dashboard" /><Empty title="This is a network-flow dataset" href="/data" action="Open flow analysis">The dashboard covers authentication and file-access logs. Pick another dataset in the sidebar, or analyse the flows in the Data Explorer.</Empty></>;
  return (
    <>
      <PageHeader title="Dashboard" actions={<><EngineSwitch value={engine} onChange={setEngine} /><RunButtons onDone={reload} /></>}>{dataset.name}</PageHeader>
      <ErrorNote>{error}</ErrorNote>
      {d && <>
        <section aria-label="Totals" className="mb-5 grid rounded-md border border-line bg-panel sm:grid-cols-2 xl:grid-cols-[1.1fr_1.1fr_1.1fr_1.1fr_1.6fr]">
          {([["Events", d.total_events, "text-ink"], ["Not flagged", d.normal_events, "text-ok"], ["Suspicious events", d.suspicious_events, "text-warn"], ["Incidents", d.incidents, "text-ink"]] as const).map(([label, value, color]) => (
            <div key={label} className="border-b border-line px-5 py-4 xl:border-r xl:border-b-0"><p className="text-sm text-soft">{label}</p><p className={`num mt-1 font-display text-[46px] leading-none font-extrabold ${value === null ? "text-soft" : color}`}>{value === null ? "–" : count(value)}</p></div>
          ))}
          <div className="px-5 py-4"><p className="mb-1.5 text-sm text-soft">Alerts by severity</p>
            {d.alerts_by_severity ? <div className="num grid grid-cols-2 gap-x-6 gap-y-0.5 text-sm">{SEVERITIES.map((s) => <p key={s} className="flex justify-between"><SeverityTag value={s} /><span>{count(d.alerts_by_severity![s])}</span></p>)}</div> : <p className="text-soft">–</p>}
          </div>
        </section>
        {!d.run && <p className="mb-5 rounded border border-line bg-navy px-4 py-3">{engineName[engine]} has not analysed this dataset yet. Run it to see suspicious events and incidents.</p>}
        <div className="mb-5 grid gap-5 xl:grid-cols-[2fr_1fr]">
          <Panel title="Events per day" aside="UTC"><ActivityChart data={d.activity} /></Panel>
          <Panel title="Incidents by severity">{d.incidents_by_severity ? <SeverityChart data={d.incidents_by_severity} /> : <p className="text-soft">Available after a run.</p>}</Panel>
        </div>
        {d.run && <Panel title="Look at these first" aside={<Link href="/incidents" className="text-link underline">All incidents</Link>}>
          {d.recent.length ? <Table label="Recent incidents" head={["Severity", "Incident", "Started (UTC)", "Lasted", "Events", "Status"]}>
            {d.recent.map((i) => <tr key={i.id}><td><SeverityTag value={i.severity} /></td><td><Link href={`/incidents/${i.id}`} className="text-link underline">{i.title}</Link> <span className="id text-soft">{i.incident_id}</span></td><td className="num whitespace-nowrap">{dateTime(i.started_at)}</td><td className="num">{duration(i.started_at, i.ended_at)}</td><td className="num">{i.event_count}</td><td>{words(i.status)}</td></tr>)}
          </Table> : <p className="text-soft">No incidents were found in this dataset.</p>}
          <p className="mt-3 text-[13px] text-soft">Run {d.run.id} took {d.run.processing_ms.toFixed(0)} ms.</p>
        </Panel>}
      </>}
    </>
  );
}
