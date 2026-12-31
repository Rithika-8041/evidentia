"use client";
import Link from "next/link";
import { useState } from "react";
import type { Engine, IncidentDetail, IncidentSummary, Run } from "@/types";
import { AssistantPanel } from "@/components/AssistantPanel";
import { EventDrawer } from "@/components/EventDrawer";
import { Empty, EngineSwitch, ErrorNote, Loading, PageHeader, Panel, SeverityTag } from "@/components/ui";
import { useApi } from "@/hooks/useApi";
import { useDataset } from "@/hooks/useDataset";
import { dateTime, plural } from "@/services/format";

interface SettingsInfo { assistant: { provider: string; model: string | null } }

export default function AssistantPage() {
  const { datasets, dataset } = useDataset();
  const [engine, setEngine] = useState<Engine>("evidentia");
  const [chosen, setChosen] = useState<number | null>(null);
  const [open, setOpen] = useState<number | null>(null);
  const auth = dataset?.kind === "auth_events";
  const { data: settings } = useApi<SettingsInfo>("/settings");
  const { data, error } = useApi<{ run: Run | null; items: IncidentSummary[] }>(auth ? `/incidents?dataset_id=${dataset.id}&engine=${engine}` : null);
  const id = data?.items.find((i) => i.id === chosen)?.id ?? data?.items[0]?.id;
  const { data: incident } = useApi<IncidentDetail>(id ? `/incidents/${id}` : null);
  if (!datasets) return <Loading />;
  const model = settings?.assistant;
  return (
    <>
      <PageHeader title="AI Assistant" actions={<EngineSwitch value={engine} onChange={setEngine} />}>
        {model && (model.provider === "none" ? "No language model is connected. Answers are assembled from the stored records, with the event IDs behind each statement." : `Using ${model.model}. Statements that cite events, addresses or times missing from the records are removed.`)}
      </PageHeader>
      <ErrorNote>{error}</ErrorNote>
      {!id && (data || !auth) && <Empty title="No incident to ask about" href="/incidents" action="Go to incidents">Run an engine on an event log first. The assistant answers questions about one incident at a time.</Empty>}
      {id && data && <div className="grid items-start gap-5 xl:grid-cols-[1fr_2fr]">
        <Panel title="Incident"><select aria-label="Incident" className="w-full text-sm" value={id} onChange={(e) => setChosen(Number(e.target.value))}>{data.items.map((i) => <option key={i.id} value={i.id}>{i.incident_id}: {i.title}</option>)}</select>
          {incident && <div className="mt-4 space-y-2 text-sm"><SeverityTag value={incident.severity} /><p className="num text-soft">{dateTime(incident.started_at)} UTC, {plural(incident.event_count, "event")}</p><p>{incident.accounts.slice(0, 6).join(", ")}</p><Link href={`/incidents/${id}`} className="text-link underline">Open the full investigation</Link></div>}</Panel>
        <Panel title="Questions">{incident ? <AssistantPanel key={id} incidentPk={id} suggestions={incident.suggested_questions} onOpenEvent={setOpen} /> : <Loading />}</Panel>
      </div>}
      {open && <EventDrawer key={open} pk={open} onClose={() => setOpen(null)} />}
    </>
  );
}
