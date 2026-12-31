"use client";
import type { CaseReport } from "@/types";
import { SEVERITIES, SEVERITY_COLOR } from "@/components/ui";
import { dateTime, day } from "@/services/format";

/** All findings on the log's own time axis, one row per severity. Choosing a mark opens that finding. */
export function CaseTimeline({ report, current, onPick }: { report: CaseReport; current: number | null; onPick: (index: number) => void }) {
  if (!report.period || report.incidents.length < 2) return null;
  const from = +new Date(report.period.from), span = Math.max(+new Date(report.period.to) - from, 1);
  const rows = SEVERITIES.filter((s) => report.incidents.some((i) => i.severity === s));
  return (
    <div>
      {rows.map((s, r) => (
        <div key={s} className="grid grid-cols-[76px_1fr] items-center"><span className="self-end pb-1 text-sm text-soft capitalize">{s}</span>
          <div className="relative h-11 border-b border-line">
            {report.incidents.map((i, n) => i.severity === s && (
              <button key={i.id} type="button" onClick={() => onPick(n)} aria-label={`Finding ${n + 1}: ${i.title}, ${dateTime(i.started_at)}`} title={`${n + 1}. ${i.title}`} className="group absolute top-0 h-full w-6 -translate-x-1/2" style={{ left: `${2 + ((+new Date(i.started_at) - from) / span) * 96}%` }}>
                <span className="rise mx-auto block w-2 origin-bottom transition-transform group-hover:scale-x-150" style={{ height: 26, marginTop: 17, background: SEVERITY_COLOR[s], animationDelay: `${0.2 + r * 0.08 + n * 0.02}s`, outline: current === n ? "2px solid #fff" : undefined, outlineOffset: 2 }} />
              </button>))}
          </div></div>))}
      <div className="num mt-1.5 flex justify-between pl-[76px] text-[13px] text-soft"><span>{day(report.period.from)}</span><span>{day(report.period.to)}</span></div>
    </div>
  );
}
