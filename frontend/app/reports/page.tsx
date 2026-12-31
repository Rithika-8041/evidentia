"use client";
import Link from "next/link";
import type { ReportRow } from "@/types";
import { Button, Empty, ErrorNote, Loading, PageHeader, Panel, SeverityTag, Table } from "@/components/ui";
import { useAction, useApi } from "@/hooks/useApi";
import { api } from "@/services/api";
import { dateTime } from "@/services/format";

export default function ReportsPage() {
  const { data, error, loading } = useApi<ReportRow[]>("/reports");
  const { busy, error: failed, run } = useAction();
  return (
    <>
      <PageHeader title="Reports">Each report is a snapshot of one incident at the time it was created, with the original records behind it.</PageHeader>
      <ErrorNote>{error ?? failed}</ErrorNote>{loading && <Loading />}
      {data?.length === 0 && <Empty title="No reports yet" href="/incidents" action="Choose an incident">Open an incident and choose PDF report or JSON report.</Empty>}
      {!!data?.length && <Panel><Table label="Reports" head={["Report", "Incident", "Severity", "Dataset", "Created (UTC)", "Download"]}>{data.map((r) => <tr key={r.id}><td className="num">{r.id}</td><td><Link href={`/incidents/${r.incident_pk}`} className="text-link underline">{r.title}</Link><br /><span className="id text-soft">{r.incident_id}</span></td><td><SeverityTag value={r.severity} /></td><td>{r.dataset_name}</td><td className="num whitespace-nowrap">{dateTime(r.created_at)}</td><td className="whitespace-nowrap">{["pdf", "json"].map((f) => <Button key={f} className="mr-2" busy={busy === `${f}${r.id}`} onClick={() => run(`${f}${r.id}`, () => api.download(`/reports/${r.id}/download?format=${f}`))}>{f.toUpperCase()}</Button>)}</td></tr>)}</Table></Panel>}
    </>
  );
}
