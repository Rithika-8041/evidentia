"use client";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useRef, useState, type DragEvent } from "react";
import type { CaseRow } from "@/types";
import { FileJson, FileSpreadsheet, FileText, Trash2, Upload, X } from "lucide-react";
import { PortalHome } from "@/components/PortalHome";
import { ScanView } from "@/components/ScanView";
import { Button, ErrorNote } from "@/components/ui";
import { SeverityBar } from "@/components/SeverityBar";
import { useAction, useApi } from "@/hooks/useApi";
import { api } from "@/services/api";
import { dateTime } from "@/services/format";

const size = (n: number) => (n < 1024 * 1024 ? `${Math.max(1, Math.round(n / 1024))} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`);

export default function UploadPage() {
  const router = useRouter();
  const input = useRef<HTMLInputElement>(null);
  const [files, setFiles] = useState<File[]>([]);
  const [over, setOver] = useState(false);
  const { busy, error, run } = useAction();
  const { data: reports, reload } = useApi<CaseRow[]>("/cases");
  const add = (list: FileList | null) => {
    const chosen = [...(list ?? [])]; // copy now: the browser empties the list when the input is reset
    setFiles((now) => [...now, ...chosen.filter((f) => !now.some((x) => x.name === f.name && x.size === f.size))]);
  };
  const drop = (e: DragEvent) => { e.preventDefault(); setOver(false); add(e.dataTransfer.files); };
  const create = (kind: "upload" | "sample") => run(kind, async () => {
    const { id } = kind === "upload" ? await api.upload<{ id: number }>("/cases", files) : await api.post<{ id: number }>("/cases/sample");
    router.push(`/report/${id}`);
  });
  if (busy === "upload" || busy === "sample") return <main className="mx-auto max-w-[940px] px-5 pt-28 pb-16"><ScanView names={busy === "sample" ? ["Sample log"] : files.map((f) => f.name)} /></main>;
  return (
    <PortalHome>
      <h1 className="text-[clamp(40px,6vw,72px)]!">Upload your logs, get a report</h1>
      <p className="mt-3 max-w-[56ch] text-[18px] text-soft">Evidentia looks for suspicious activity and shows the original log lines behind every finding.</p>
      <div data-over={over} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={drop} className="frame mt-8 bg-panel">
        <i className="corner" /><i className="corner" /><i className="corner" /><i className="corner" />
        <div className="flex flex-wrap items-center justify-between gap-x-10 gap-y-6 px-7 py-9 sm:px-10">
          <div><p className="font-display text-[30px] leading-tight font-extrabold">{over ? "Let go to add them" : "Drop your log files here"}</p><p className="mt-1 text-soft">CSV, JSON or Linux login logs, up to 10 files together.</p></div>
          <Button onClick={() => input.current?.click()} className="flex items-center gap-2.5 px-5 py-3 text-[16px]!"><Upload size={18} aria-hidden />Choose files</Button>
          <input ref={input} type="file" multiple hidden aria-label="Log files" accept=".csv,.json,.jsonl,.log,.txt" onChange={(e) => { add(e.target.files); e.target.value = ""; }} />
        </div>
        {files.length > 0 && <ul className="border-t border-line px-7 py-4 sm:px-10">{files.map((f) => {
          const Icon = /csv$/i.test(f.name) ? FileSpreadsheet : /jsonl?$/i.test(f.name) ? FileJson : FileText;
          return <li key={f.name + f.size} className="rise flex items-center gap-3 py-2"><Icon size={20} className="shrink-0 text-tealink" aria-hidden /><span className="min-w-0 flex-1 truncate">{f.name}</span><span className="num text-sm text-soft">{size(f.size)}</span><button type="button" aria-label={`Remove ${f.name}`} className="rounded p-1 text-soft hover:bg-raised hover:text-ink" onClick={() => setFiles(files.filter((x) => x !== f))}><X size={18} aria-hidden /></button></li>;
        })}</ul>}
      </div>
      <ErrorNote>{error}</ErrorNote>
      <div className="mt-7 flex flex-wrap items-center gap-x-6 gap-y-3">
        <Button kind="primary" className="px-7 py-3 text-[18px]!" disabled={!files.length} onClick={() => create("upload")}>Create report</Button>
        <button type="button" className="text-link underline underline-offset-4" onClick={() => create("sample")}>No logs at hand? Try a sample</button>
      </div>
      {!!reports?.length && <section className="mt-14"><h2 className="font-display text-[30px]! font-extrabold!">Your reports</h2>
        <ul className="mt-3 grid gap-3 sm:grid-cols-2">{reports.map((r) => (
          <li key={r.id} className="group flex flex-col justify-between gap-4 rounded-md bg-panel p-5 transition-colors hover:bg-raised">
            <div><Link href={`/report/${r.id}`} className="font-medium text-ink underline decoration-line decoration-2 underline-offset-4 group-hover:decoration-teal">{r.name}</Link><p className="mt-1.5 text-sm text-soft">{r.summary}</p></div>
            <div className="flex items-center justify-between gap-3"><SeverityBar counts={r.severities} /><span className="num text-[13px] whitespace-nowrap text-soft">{dateTime(r.created_at)} UTC</span>
              <button type="button" aria-label={`Delete ${r.name}`} className="rounded p-1.5 text-soft hover:text-crit" onClick={() => { if (window.confirm(`Delete the report "${r.name}"? This can't be undone.`)) run("delete", async () => { await api.remove(`/cases/${r.id}`); reload(); }); }}><Trash2 size={17} aria-hidden /></button></div>
          </li>))}</ul></section>}
    </PortalHome>
  );
}
