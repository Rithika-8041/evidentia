"use client";
import Link from "next/link";
import { useState } from "react";
import type { Comparison, Engine, IncidentRef, Metrics } from "@/types";
import { EngineBars } from "@/components/charts";
import { EventDrawer } from "@/components/EventDrawer";
import { RunButtons } from "@/components/RunButtons";
import { Empty, EngineTag, ErrorNote, Loading, PageHeader, Panel, Table } from "@/components/ui";
import { useApi } from "@/hooks/useApi";
import { useDataset } from "@/hooks/useDataset";
import { count, dateTime, engineName, score, sentence, words } from "@/services/format";

const ENGINES: Engine[] = ["baseline", "evidentia"];
const STATE: Record<string, string> = { correct: "text-ok", partial: "text-warn", missed: "text-crit", escalated: "text-warn", suppressed: "text-soft", not_flagged: "text-soft" };
const STATE_TEXT: Record<string, string> = { correct: "Correct", partial: "Partly found", missed: "Missed", escalated: "Raised as incident", suppressed: "Reviewed, not raised", not_flagged: "Not flagged" };

const Refs = ({ items }: { items: IncidentRef[] }) => <>{items.slice(0, 3).map((i) => <Link key={i.id} href={`/incidents/${i.id}`} className="id mr-2 text-link underline">{i.incident_id}</Link>)}{items.length > 3 && <span className="text-soft">and {items.length - 3} more</span>}</>;
const Cell = ({ state, items, extra }: { state: string; items: IncidentRef[]; extra?: string }) => <td><span className={STATE[state]}>{STATE_TEXT[state]}</span>{extra && <span className="num text-soft"> {extra}</span>}<br /><Refs items={items} /></td>;

function Confusion({ engine, m }: { engine: Engine; m: Metrics }) {
  const cell = (n: number, label: string, good: boolean) => <td className={`num border border-line p-3 text-center ${good ? "" : "bg-crit/10"}`}><span className="text-[19px] font-semibold">{count(n)}</span><br /><span className="text-[13px] text-soft">{label}</span></td>;
  return <table className="w-full border-collapse text-sm"><caption className="mb-2 text-left font-medium"><EngineTag engine={engine} /></caption><thead><tr><td /><th scope="col" className="p-1 text-center!">In an incident</th><th scope="col" className="p-1 text-center!">Not in one</th></tr></thead>
    <tbody><tr><th scope="row" className="pr-2">Malicious</th>{cell(m.confusion.tp, "found", true)}{cell(m.confusion.fn, "missed", false)}</tr><tr><th scope="row" className="pr-2">Not malicious</th>{cell(m.confusion.fp, "false positive", false)}{cell(m.confusion.tn, "left alone", true)}</tr></tbody></table>;
}

export default function ComparePage() {
  const { datasets, dataset } = useDataset();
  const [iou, setIou] = useState(0.5);
  const [scenario, setScenario] = useState("");
  const [open, setOpen] = useState<number | null>(null);
  const auth = dataset?.kind === "auth_events";
  const ready = auth && !!dataset.latest_runs?.baseline && !!dataset.latest_runs?.evidentia;
  const { data: c, error, loading, reload } = useApi<Comparison>(ready ? `/comparison/${dataset.id}?iou=${iou}` : null);
  if (!datasets) return <Loading />;
  const header = <PageHeader title="Engine Comparison" actions={<RunButtons onDone={reload} />}>{c ? `${c.dataset_name}. Both engines processed the same ${count(c.event_count)} events, checked by input fingerprint ${c.input_hash.slice(0, 12)}.` : "Run both engines on the same dataset and compare what they found."}</PageHeader>;
  if (!auth) return <>{header}<Empty title="Choose an event log" href="/data" action="Open the Data Explorer">The two engines work on authentication and file-access logs.</Empty></>;
  if (!ready) return <>{header}<Empty title="Both engines need a run">Still to run on this dataset: {ENGINES.filter((e) => !dataset.latest_runs?.[e]).map((e) => engineName[e]).join(" and ")}. Use the buttons above.</Empty></>;
  if (loading) return <>{header}<Loading what="Evaluating" /></>;
  if (!c) return <>{header}<ErrorNote>{error}</ErrorNote></>;

  const e = c.engines, b = e.baseline.metrics, p = e.evidentia.metrics;
  const pick = (f: (m: Metrics) => number | null) => ({ baseline: b && f(b), evidentia: p && f(p) });
  const headline: [string, string, (m: Metrics) => number | null][] = [["Event F1", "Finding malicious events", (m) => m.detection.f1], ["Incident F1", "Finding whole incidents", (m) => m.incidents.f1], ["Pairwise F1", "Connecting the right events", (m) => m.pairwise.f1]];
  type Row = [string, string, (x: Engine) => string];
  const M = (x: Engine) => e[x].metrics!;
  const table: Row[] = [
    ["Alerts raised", "Rule or model hits. One event can have several baseline alerts.", (x) => count(e[x].alerts)],
    ["Incident groups", "", (x) => count(e[x].incidents)],
    ["Reviewed, not raised", "", (x) => count(e[x].suppressed)],
    ["Processing time", "Engine only, without database work", (x) => `${e[x].processing_ms.toFixed(0)} ms`],
    ...(b && p ? [
      ["Correctly detected incidents", `of ${b.incidents.true_total} real ones, overlap at least ${iou}`, (x) => count(M(x).incidents.correct)],
      ["Partly found incidents", "Some events found, overlap too low", (x) => count(M(x).incidents.partial)],
      ["Missed incidents", "No event in any incident", (x) => count(M(x).incidents.missed)],
      ["False-positive incidents", "Only harmless events inside", (x) => count(M(x).incidents.false_positive)],
      ["Ambiguous-only incidents", "No right answer, not scored", (x) => count(M(x).incidents.ambiguous_only)],
      ["Incorrectly merged incidents", "Two or more real incidents in one", (x) => count(M(x).incidents.merged)],
      ["Correctly correlated events", "Malicious events in their matching incident", (x) => count(M(x).correlated_events)],
      ["Event precision", "", (x) => score(M(x).detection.precision)], ["Event recall", "", (x) => score(M(x).detection.recall)], ["Event F1", "", (x) => score(M(x).detection.f1)],
      ["Alert-level F1", "Counting every alerted event, grouped or not", (x) => score(M(x).detection.alert_f1)],
      ["Incident precision", "", (x) => score(M(x).incidents.precision)], ["Incident recall", "", (x) => score(M(x).incidents.recall)],
      ["Grouping precision", "B-cubed: how pure the groups are", (x) => score(M(x).grouping.precision)], ["Grouping recall", "B-cubed: how complete the groups are", (x) => score(M(x).grouping.recall)],
      ["Pairwise correlation F1", "Over all pairs of events", (x) => score(M(x).pairwise.f1)],
      ["Benign anomalies raised", `of ${b.benign_anomalies.events} harmless but odd events`, (x) => count(M(x).benign_anomalies.in_incidents)],
    ] as Row[] : []),
  ];
  const kinds = [...new Set([...(c.attack_cases ?? []), ...(c.other_cases ?? [])].map((x) => x.scenario_type))].sort();
  const attacks = c.attack_cases?.filter((x) => !scenario || x.scenario_type === scenario) ?? [], others = c.other_cases?.filter((x) => !scenario || x.scenario_type === scenario) ?? [];
  const diffs = c.event_differences.filter((x) => !scenario || x.scenario_type === scenario);
  return (
    <>
      {header}
      {!b && <p className="mb-5 rounded border border-line bg-navy px-4 py-3">This dataset has no ground-truth labels, so precision, recall and other quality scores can&apos;t be calculated. Counts and differences are shown instead.</p>}
      {b && p && <>
        <section aria-label="Main scores" className="mb-5 grid rounded-md border border-line bg-panel md:grid-cols-3">{headline.map(([name, what, f]) => <div key={name} className="border-line px-5 py-4 md:border-r md:last:border-r-0"><p className="font-medium">{name}</p><p className="text-sm text-soft">{what}</p>
          <div className="num mt-3 space-y-1.5">{ENGINES.map((x) => <div key={x} className="grid grid-cols-[92px_1fr_54px] items-center gap-2 text-sm"><EngineTag engine={x} /><div className="h-2 bg-raised"><div className="h-full" style={{ width: `${(f(M(x)) ?? 0) * 100}%`, background: x === "baseline" ? "#6a8fd8" : "#12a594" }} /></div><span className="text-right font-semibold">{score(f(M(x)))}</span></div>)}</div></div>)}</section>
        <div className="mb-5 grid gap-5 xl:grid-cols-2">
          <Panel title="Quality scores" aside="0 to 1, higher is better"><EngineBars ratio label="Quality scores by engine" rows={[{ name: "Event prec.", ...pick((m) => m.detection.precision) }, { name: "Event recall", ...pick((m) => m.detection.recall) }, { name: "Incident prec.", ...pick((m) => m.incidents.precision) }, { name: "Incident recall", ...pick((m) => m.incidents.recall) }, { name: "Group prec.", ...pick((m) => m.grouping.precision) }, { name: "Group recall", ...pick((m) => m.grouping.recall) }]} /></Panel>
          <Panel title="Incident outcomes" aside={`${b.incidents.true_total} real incidents`}><EngineBars label="Incident outcomes by engine" rows={[{ name: "Correct", ...pick((m) => m.incidents.correct) }, { name: "Partly found", ...pick((m) => m.incidents.partial) }, { name: "Missed", ...pick((m) => m.incidents.missed) }, { name: "False positive", ...pick((m) => m.incidents.false_positive) }, { name: "Merged", ...pick((m) => m.incidents.merged) }]} /></Panel>
        </div>
      </>}
      <div className="grid items-start gap-5 xl:grid-cols-[1.5fr_1fr]">
        <Panel title="Side by side"><Table label="All results" head={["Measure", <EngineTag key="b" engine="baseline" />, <EngineTag key="e" engine="evidentia" />]}>{table.map(([n, hint, f]) => <tr key={n}><td>{n}{hint && <span className="block text-[13px] text-soft">{hint}</span>}</td><td className="num">{f("baseline")}</td><td className="num">{f("evidentia")}</td></tr>)}</Table></Panel>
        <div className="space-y-5">
          {b && p && <Panel title="Confusion matrix" aside="Events"><div className="space-y-5"><Confusion engine="baseline" m={b} /><Confusion engine="evidentia" m={p} /></div></Panel>}
          <Panel title="How to read this"><ul className="list-disc space-y-1.5 pl-5 text-sm text-soft"><li>One dataset is one sample. Try other seeds, or see docs/BENCHMARK.md for averages over ten logs.</li><li>The model was trained on logs from the same generator with different seeds. Real logs would score differently.</li><li>Benign anomalies count as harmless. Ambiguous events are left out of the scores.</li></ul>
            {b && <label className="mt-4 block text-sm">Overlap needed for a correct incident<select aria-label="Overlap threshold" className="ml-2" value={iou} onChange={(x) => setIou(Number(x.target.value))}>{[0.3, 0.5, 0.7, 0.9].map((v) => <option key={v}>{v}</option>)}</select></label>}</Panel>
        </div>
      </div>
      {b && <><div className="mt-8 mb-4 flex flex-wrap items-center justify-between gap-3"><h2 className="text-[20px]">Case by case</h2><label className="flex items-center gap-2 text-sm text-soft">Incident type<select value={scenario} onChange={(x) => setScenario(x.target.value)}><option value="">All types</option>{kinds.map((k) => <option key={k} value={k}>{sentence(k)}</option>)}</select></label></div>
        {attacks.length > 0 && <Panel title="Real incidents" aside="Known from the hidden labels"><div className="max-h-[520px] overflow-y-auto"><Table label="Real incidents by engine" head={["Incident type", "Events", "Baseline", "Evidentia"]}>{attacks.map((x) => <tr key={x.scenario_id}><td>{sentence(x.scenario_type)}<br /><span className="id text-soft">{x.scenario_id}</span></td><td className="num">{x.events}</td><Cell state={x.baseline.state} items={x.baseline.incidents} extra={`${x.baseline.events_found}/${x.events}`} /><Cell state={x.evidentia.state} items={x.evidentia.incidents} extra={`${x.evidentia.events_found}/${x.events}`} /></tr>)}</Table></div></Panel>}
        {others.length > 0 && <Panel title="Harmless and ambiguous activity" aside="Raising a harmless case is a false positive" className="mt-5"><div className="max-h-[520px] overflow-y-auto"><Table label="Benign and ambiguous cases by engine" head={["Case", "Truth", "Events", "Baseline", "Evidentia"]}>{others.map((x) => <tr key={x.scenario_id}><td>{sentence(x.scenario_type)}<br /><span className="font-mono text-[13px] text-soft">{x.event_ids.slice(0, 3).join(", ")}{x.event_ids.length > 3 && ", …"}</span></td><td>{words(x.label)}</td><td className="num">{x.events}</td><Cell state={x.baseline.state} items={x.baseline.incidents} /><Cell state={x.evidentia.state} items={x.evidentia.incidents} /></tr>)}</Table></div></Panel>}
        <Panel title="Labelled composition of each incident" className="mt-5"><div className="grid gap-6 lg:grid-cols-2">{ENGINES.map((x) => <div key={x} className="max-h-96 overflow-y-auto"><Table label={`${x} incidents`} head={[<EngineTag key="t" engine={x} />, "Contains"]}>{e[x].incident_list.filter((i) => !scenario || i.scenario_types?.includes(scenario)).map((i) => <tr key={i.id}><td><Refs items={[i]} /><br />{i.title}</td><td className={i.kind === "false_positive" ? "text-crit" : ""}>{i.scenario_types?.map((s) => words(s)).join(", ")}{i.merged && " (merged)"}</td></tr>)}</Table></div>)}</div></Panel></>}
      <Panel title="Events only one engine put in an incident" className="mt-5" aside={`${c.agreement.both} in both, ${c.agreement.only_baseline} only baseline, ${c.agreement.only_evidentia} only Evidentia`}>
        <div className="max-h-[480px] overflow-y-auto"><Table label="Event differences" head={["Event", "Time (UTC)", "Account", "Activity", "Found by", "Truth", "Incident"]}>{diffs.map((x) => <tr key={`${x.flagged_by}${x.event_pk}`}><td><button type="button" className="id text-link underline" onClick={() => setOpen(x.event_pk)}>{x.event_id}</button></td><td className="num whitespace-nowrap">{dateTime(x.timestamp)}</td><td>{x.username ?? "–"}</td><td>{words(x.event_type)} {x.status}</td><td><EngineTag engine={x.flagged_by} /></td><td>{x.label ? words(x.label) : "unknown"}</td><td><Refs items={[x.incident]} /></td></tr>)}</Table></div>
        {!diffs.length && <p className="text-soft">No differences here.</p>}
      </Panel>
      {open && <EventDrawer key={open} pk={open} onClose={() => setOpen(null)} />}
    </>
  );
}
