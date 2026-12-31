"use client";
import { ChevronDown, Download, Plus } from "lucide-react";
import Link from "next/link";
import { Fragment, use, useState } from "react";
import type { CaseIncident, CaseReport, Statement } from "@/types";
import { CaseTimeline } from "@/components/CaseTimeline";
import { EvidenceThread } from "@/components/EvidenceThread";
import { Button, ErrorNote, Loading, SEVERITIES, SEVERITY_COLOR, SeverityTag, Table } from "@/components/ui";
import { useAction, useApi } from "@/hooks/useApi";
import { api } from "@/services/api";
import { count, dateTime, day, plural } from "@/services/format";

const PREVIEW = 6;
const original = (o: Record<string, unknown>) => (typeof o.line === "string" ? o.line : Object.entries(o).filter(([, v]) => v !== null && v !== "").map(([k, v]) => `${k}=${v}`).join("  "));
const texts = (items: Statement[], kind: string) => items.filter((s) => s.kind === kind).map((s) => s.text).join(" ");

/** The original line with its account and address marked. The text itself is never changed. */
function Line({ text, marks }: { text: string; marks: (string | null)[] }) {
  const words = marks.filter((m): m is string => !!m && m.length > 1);
  if (!words.length) return <>{text}</>;
  const parts = text.split(new RegExp(`(${words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})`, "i"));
  return <>{parts.map((p, i) => i % 2 ? <mark key={i} className="bg-warn/20 px-0.5 text-warn">{p}</mark> : <Fragment key={i}>{p}</Fragment>)}</>;
}

function Finding({ i, n, open, onToggle, details }: { i: CaseIncident; n: number; open: boolean; onToggle: () => void; details: boolean }) {
  const [all, setAll] = useState(false);
  const facts = i.facts.length > 1 ? i.facts.slice(1) : i.facts;
  return (
    <article id={`finding-${n}`} className="rise scroll-mt-6 rounded-md bg-panel" style={{ animationDelay: `${Math.min(n, 10) * 0.07}s` }}>
      <h3 className="text-base!">
        <button type="button" aria-expanded={open} onClick={onToggle} className="group flex w-full items-center gap-5 px-5 py-4 text-left sm:px-7">
          <span aria-hidden className="h-9 w-2 shrink-0" style={{ background: SEVERITY_COLOR[i.severity] }} />
          <span className="min-w-0 flex-1 text-[18px] leading-snug">{i.title}</span>
          <span className="hidden font-normal sm:block"><SeverityTag value={i.severity} /></span><span className="num hidden w-[128px] text-sm font-normal text-soft md:block">{dateTime(i.started_at)}</span>
          <ChevronDown size={20} aria-hidden className={`shrink-0 text-soft transition-transform duration-300 group-hover:text-ink ${open ? "rotate-180" : ""}`} />
        </button>
      </h3>
      {open && (
        <div className="space-y-7 px-5 pt-2 pb-8 sm:px-7">
          <EvidenceThread evidence={i.evidence} />
          <section><h4 className="font-semibold">What happened</h4><ul className="mt-1.5 list-disc space-y-1 pl-5 marker:text-teal">{facts.map((f) => <li key={f.text}>{f.text}</li>)}</ul></section>
          <div className="grid gap-x-10 gap-y-6 md:grid-cols-2">
            <section><h4 className="font-semibold text-hot">Why it matters</h4><p className="mt-1.5">{texts(i.interpretations, "concern")}</p></section>
            <section><h4 className="font-semibold text-ok">It could also be harmless</h4><p className="mt-1.5">{texts(i.interpretations, "alternative")}</p></section>
          </div>
          <section><h4 className="font-semibold">The evidence</h4>
            <ol className="mt-2 rounded bg-ground py-2">{(all ? i.evidence : i.evidence.slice(0, PREVIEW)).map((e) => (
              <li key={e.event_id} className="grid gap-x-5 px-4 py-1.5 md:grid-cols-[190px_1fr]"><span className="truncate text-[13px] text-soft" title={e.file}>{e.file}, {typeof e.original.line === "string" ? "line" : "row"} {e.row}</span><code className="font-mono text-[13px] leading-relaxed [overflow-wrap:anywhere]"><Line text={original(e.original)} marks={[e.username, e.source_ip]} /></code></li>))}</ol>
            <p className="mt-2 text-sm text-soft">{i.evidence.length > PREVIEW && <button type="button" className="text-link underline underline-offset-4" onClick={() => setAll(!all)}>{all ? "Show fewer lines" : `Show all ${i.evidence.length} lines`}</button>}{i.evidence.length < i.event_count && ` The report keeps ${i.evidence.length} of ${count(i.event_count)} entries.`}</p>
          </section>
          <section><h4 className="font-semibold">What to do</h4><ol className="mt-1.5 list-decimal space-y-1.5 pl-5 marker:text-teal">{i.next_steps.map((s) => <li key={s}>{s}</li>)}</ol></section>
          {details && <Link href={`/incidents/${i.id}`} className="inline-block text-sm text-link underline underline-offset-4">Investigate in the detailed view</Link>}
        </div>)}
    </article>
  );
}

export default function ReportPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const { data: r, error } = useApi<CaseReport & { has_details: boolean }>(`/cases/${encodeURIComponent(id)}`);
  const [open, setOpen] = useState<number | null>(0);
  const { busy, error: failed, run } = useAction();
  if (error) return <><ErrorNote>{error}</ErrorNote><Link href="/#upload" className="text-link underline">Back to upload</Link></>;
  if (!r) return <Loading what="Opening report" />;
  const pick = (n: number) => { setOpen(n); requestAnimationFrame(() => document.getElementById(`finding-${n + 1}`)?.scrollIntoView({ behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" })); };
  return (
    <>
      <header className="rise">
        <p className="text-soft">{r.name}{r.synthetic && " (made-up data)"}</p>
        <h1 className="mt-2 max-w-[19ch] text-[clamp(40px,6.4vw,76px)]!">{r.summary}</h1>
        {r.period && <p className="num mt-4 text-[17px] text-soft">{count(r.events)} events from {day(r.period.from)} to {day(r.period.to)}, {plural(r.accounts, "account")}.</p>}
        <div className="mt-6 flex flex-wrap gap-3">
          <Button kind="primary" className="flex items-center gap-2.5 px-5 py-3 text-[16px]!" busy={busy === "pdf"} onClick={() => run("pdf", () => api.download(`/cases/${r.id}/download?format=pdf`))}><Download size={18} aria-hidden />{busy === "pdf" ? "Preparing PDF" : "Download PDF"}</Button>
          <Link href="/#upload" className="flex items-center gap-2 rounded border border-line bg-raised px-5 py-3 text-[16px] transition-colors hover:border-soft"><Plus size={18} aria-hidden />New report</Link>
        </div>
        <ErrorNote>{failed}</ErrorNote>
      </header>
      {r.incidents.length > 0 && <section className="mt-12">
        <div className="mb-6 flex flex-wrap items-center gap-x-8 gap-y-3">{SEVERITIES.filter((s) => r.severities[s]).map((s) => <span key={s} className="flex items-baseline gap-2.5"><span className="num font-display text-[44px] leading-none font-extrabold" style={{ color: SEVERITY_COLOR[s] }}>{r.severities[s]}</span><span className="capitalize">{s}</span></span>)}</div>
        <CaseTimeline report={r} current={open} onPick={pick} />
        <h2 className="mt-12 mb-4 font-display text-[32px]! font-extrabold!">Findings, most serious first</h2>
        <div className="space-y-3">{r.incidents.map((i, n) => <Finding key={i.id} i={i} n={n + 1} open={open === n} onToggle={() => setOpen(open === n ? null : n)} details={r.has_details} />)}</div>
      </section>}
      {r.traffic.map((t) => (
        <section key={t.file} className="mt-14"><h2 className="font-display text-[32px]! font-extrabold!">Network traffic: {t.file}</h2>
          <p className="mt-2 mb-5 max-w-[70ch]">A model learned from {count(t.train_flows)} of these {t.format} flows and was tested on {count(t.test_flows)} others. It recognised {count(t.confusion.tp)} of {count(t.confusion.tp + t.confusion.fn)} attacks and wrongly flagged {count(t.confusion.fp)} of {count(t.confusion.fp + t.confusion.tn)} normal flows.</p>
          <Table label={`Traffic types in ${t.file}`} head={["Traffic type", "Flows tested", "Flagged as attack"]}>{t.by_category.map((c) => <tr key={c.category} className="num"><td>{c.category}</td><td>{count(c.test_flows)}</td><td>{count(c.flagged)}</td></tr>)}</Table></section>))}
      <section className="mt-16 grid gap-10 border-t border-line pt-8 md:grid-cols-2">
        <div><h2 className="mb-2">Files</h2><ul className="space-y-2.5">{r.files.map((f) => <li key={f.name}><span className="[overflow-wrap:anywhere]">{f.name}</span><br /><span className={`text-sm ${f.used ? "text-soft" : "text-warn"}`}>{!f.used && "Not used. "}{f.message}</span></li>)}</ul></div>
        <div><h2 className="mb-2">What this report can&apos;t tell you</h2><ul className="list-disc space-y-1.5 pl-5 text-sm text-soft">{r.limitations.map((l) => <li key={l}>{l}</li>)}</ul></div>
      </section>
    </>
  );
}
