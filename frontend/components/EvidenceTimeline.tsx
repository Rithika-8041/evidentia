"use client";
import { useMemo } from "react";
import type { IncidentEvent, Link } from "@/types";
import { dateTime, time } from "@/services/format";

const LANE = 46, LEFT = 170, WIDTH = 1040, TOP = 26, MAX_LANES = 10;
const FILL: Record<string, string> = { success: "#55b57a", failure: "#e0a83e", denied: "#e5823f" };

/** Events on their real time axis, one lane per account. Curves are the scored relationships between them. */
export function EvidenceTimeline({ events, links, selected, onSelect }: { events: IncidentEvent[]; links: Link[]; selected: number | null; onSelect: (pk: number) => void }) {
  const { lanes, place, ticks, hidden } = useMemo(() => {
    const names = [...new Set(events.map((e) => e.username ?? "no username"))];
    const lanes = names.slice(0, MAX_LANES);
    const start = +new Date(events[0].timestamp), span = Math.max(+new Date(events.at(-1)!.timestamp) - start, 1000);
    const place = new Map<number, { x: number; y: number }>();
    for (const e of events) {
      const lane = lanes.indexOf(e.username ?? "no username");
      if (lane >= 0) place.set(e.id, { x: LEFT + 14 + ((+new Date(e.timestamp) - start) / span) * (WIDTH - LEFT - 34), y: TOP + lane * LANE + LANE / 2 });
    }
    const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => ({ x: LEFT + 14 + f * (WIDTH - LEFT - 34), text: time(new Date(start + f * span).toISOString()) }));
    return { lanes, place, ticks, hidden: names.length - lanes.length };
  }, [events]);
  const height = TOP + lanes.length * LANE + 8;
  return (
    <figure>
      <div className="overflow-x-auto">
        <svg viewBox={`0 0 ${WIDTH} ${height}`} className="min-w-[760px]" role="group" aria-label="Incident timeline by account">
          {ticks.map((t) => <g key={t.x}><line x1={t.x} x2={t.x} y1={TOP - 6} y2={height - 6} stroke="#303a45" /><text x={t.x} y={13} fill="#a3b0bd" fontSize="12" textAnchor={t === ticks[0] ? "start" : t === ticks.at(-1) ? "end" : "middle"}>{t.text}</text></g>)}
          {lanes.map((l, i) => <g key={l}><line x1={LEFT} x2={WIDTH} y1={TOP + i * LANE + LANE / 2} y2={TOP + i * LANE + LANE / 2} stroke="#303a45" /><text x={0} y={TOP + i * LANE + LANE / 2 + 4} fill="#e6ebf0" fontSize="13">{l.length > 22 ? `${l.slice(0, 21)}…` : l}</text></g>)}
          {links.map((l) => {
            const a = place.get(l.source_pk), b = place.get(l.target_pk);
            if (!a || !b) return null;
            const on = selected === l.source_pk || selected === l.target_pk;
            const bend = a.y === b.y ? a.y - Math.min(18, 5 + Math.abs(b.x - a.x) / 9) : (a.y + b.y) / 2;
            return <path key={l.id} d={`M${a.x} ${a.y} Q${(a.x + b.x) / 2} ${bend} ${b.x} ${b.y}`} fill="none" stroke={on ? "#4cc9b9" : "#8db4e0"} strokeOpacity={on ? 1 : selected ? 0.18 : 0.45} strokeWidth={on ? 2 : 1.2} />;
          })}
          {events.map((e) => {
            const p = place.get(e.id);
            if (!p) return null;
            const color = FILL[e.status] ?? "#a3b0bd", solid = e.role === "alerted";
            const shape = { fill: solid ? color : "#1b2128", stroke: selected === e.id ? "#ffffff" : solid ? "#1b2128" : color, strokeWidth: selected === e.id ? 2.5 : 2 };
            return (
              <g key={e.id} role="button" tabIndex={0} className="cursor-pointer" aria-label={`${e.event_id}, ${e.event_type} ${e.status}, ${dateTime(e.timestamp)}`}
                onClick={() => onSelect(e.id)} onKeyDown={(k) => { if (k.key === "Enter" || k.key === " ") { k.preventDefault(); onSelect(e.id); } }}>
                <title>{`${e.event_id}: ${e.event_type} ${e.status}${e.resource ? ` on ${e.resource}` : ""}\n${dateTime(e.timestamp)} UTC from ${e.source_ip ?? "unknown address"}`}</title>
                <circle cx={p.x} cy={p.y} r={13} fill="transparent" />
                {e.event_type === "login" || e.event_type === "logout" ? <circle cx={p.x} cy={p.y} r={6.5} {...shape} /> : <rect x={p.x - 6} y={p.y - 6} width={12} height={12} {...shape} />}
              </g>
            );
          })}
        </svg>
      </div>
      <figcaption className="mt-2 flex flex-wrap gap-x-5 gap-y-1 text-[13px] text-soft">
        <span>Circle: login. Square: resource access.</span>
        <span className="flex gap-3">{Object.entries(FILL).map(([k, c]) => <span key={k} className="flex items-center gap-1.5"><span aria-hidden className="size-2.5 rounded-full" style={{ background: c }} />{k}</span>)}</span>
        <span>Outline only: context, not flagged itself.</span>{links.length > 0 && <span>Curve: scored link.</span>}
        {hidden > 0 && <span>{hidden} more accounts are in the event list below.</span>}
      </figcaption>
    </figure>
  );
}
