"use client";
import type { CaseIncident } from "@/types";
import { time } from "@/services/format";

const COLOR: Record<string, string> = { success: "#5fcb8b", failure: "#f2b544", denied: "#f58b4a" };
const LEVEL: Record<string, number> = { success: 22, failure: 62, denied: 82 };

/** The events of one finding as a line that draws itself. Height shows the outcome: got in (top) or was stopped (bottom). */
export function EvidenceThread({ evidence }: { evidence: CaseIncident["evidence"] }) {
  const step = Math.ceil(evidence.length / 40); // long bursts are thinned, always keeping the last event
  const shown = evidence.filter((_, i) => i % step === 0 || i === evidence.length - 1);
  if (shown.length < 2) return null;
  const points = shown.map((e, i) => ({ e, x: 16 + (i / (shown.length - 1)) * 968, y: LEVEL[e.status] ?? 42 }));
  const path = points.map((p, i) => {
    if (!i) return `M${p.x} ${p.y}`;
    const q = points[i - 1], bend = (p.x - q.x) / 2;
    return `C${q.x + bend} ${q.y} ${p.x - bend} ${p.y} ${p.x} ${p.y}`;
  }).join(" ");
  const kinds = [...new Set(shown.map((e) => e.status))];
  return (
    <figure>
      <svg viewBox="0 0 1000 104" className="w-full overflow-visible" role="img" aria-label={`${evidence.length} events in order: ${kinds.map((k) => `${evidence.filter((e) => e.status === k).length} ${k}`).join(", ")}`}>
        <path d={path} pathLength={1} className="draw" fill="none" stroke="#62e0cf" strokeWidth="2.5" vectorEffect="non-scaling-stroke" />
        {points.map(({ e, x, y }, i) => (
          <g key={e.event_id} className="pop" style={{ animationDelay: `${0.15 + (i / points.length) * 0.9}s` }}>
            <title>{`${time(e.timestamp)}: ${e.event_type.replaceAll("_", " ")} ${e.status}`}</title>
            {e.event_type === "login" ? <circle cx={x} cy={y} r={7} fill={COLOR[e.status] ?? "#a7b7c5"} stroke="#151f29" strokeWidth={3} /> : <rect x={x - 6.5} y={y - 6.5} width={13} height={13} fill={COLOR[e.status] ?? "#a7b7c5"} stroke="#151f29" strokeWidth={3} />}
          </g>))}
      </svg>
      <figcaption className="num mt-1 flex flex-wrap justify-between gap-3 text-[13px] text-soft"><span>{time(evidence[0].timestamp)}</span><span className="flex gap-4">{kinds.map((k) => <span key={k} className="flex items-center gap-1.5"><span aria-hidden className="size-2.5 rounded-full" style={{ background: COLOR[k] ?? "#a7b7c5" }} />{k}</span>)}<span>circle: login, square: file or command</span></span><span>{time(evidence.at(-1)!.timestamp)}</span></figcaption>
    </figure>
  );
}
