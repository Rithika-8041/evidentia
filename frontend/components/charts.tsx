"use client";
import { Bar, BarChart, CartesianGrid, Cell, LabelList, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Dashboard, Engine, Severity } from "@/types";
import { count, day, engineName, score } from "@/services/format";
import { ENGINE_COLOR, SEVERITIES, SEVERITY_COLOR } from "@/components/ui";

const TICK = { fill: "#a3b0bd", fontSize: 12 };
const TOOLTIP = { contentStyle: { background: "#242c35", border: "1px solid #303a45", borderRadius: 4, fontSize: 13 }, itemStyle: { color: "#e6ebf0" }, labelStyle: { color: "#a3b0bd" }, cursor: { fill: "#ffffff0a" } };
const legend = (value: string) => <span className="text-sm text-ink">{value}</span>;

export function ActivityChart({ data }: { data: Dashboard["activity"] }) {
  const analysed = data.some((d) => d.suspicious !== null);
  const rows = data.map((d) => ({ day: day(d.day), normal: d.events - (d.suspicious ?? 0), suspicious: d.suspicious ?? 0 }));
  return (
    <div className="h-64" role="img" aria-label={`Events per day over ${data.length} days`}>
      <ResponsiveContainer initialDimension={{ width: 600, height: 256 }}>
        <BarChart data={rows} margin={{ left: -12, right: 4, top: 8 }} barCategoryGap="28%">
          <CartesianGrid vertical={false} stroke="#303a45" /><XAxis dataKey="day" tick={TICK} tickLine={false} axisLine={{ stroke: "#303a45" }} minTickGap={12} />
          <YAxis tick={TICK} tickLine={false} axisLine={false} allowDecimals={false} /><Tooltip {...TOOLTIP} />
          {analysed && <Legend formatter={legend} iconType="square" iconSize={10} />}
          <Bar isAnimationActive={false} name={analysed ? "Not flagged" : "Events, not analysed yet"} dataKey="normal" stackId="a" fill={analysed ? "#3f8f5e" : "#5b6b7b"} stroke="#1b2128" strokeWidth={1} />
          {analysed && <Bar isAnimationActive={false} name="Suspicious" dataKey="suspicious" stackId="a" fill="#e0a83e" stroke="#1b2128" strokeWidth={1} radius={[3, 3, 0, 0]} />}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function SeverityChart({ data }: { data: Record<Severity, number> }) {
  const rows = SEVERITIES.map((s) => ({ name: s[0].toUpperCase() + s.slice(1), severity: s, value: data[s] }));
  return (
    <div className="h-64" role="img" aria-label={rows.map((r) => `${r.name}: ${r.value}`).join(", ")}>
      <ResponsiveContainer initialDimension={{ width: 320, height: 256 }}>
        <BarChart data={rows} layout="vertical" margin={{ right: 32, left: 4 }} barSize={22}>
          <XAxis type="number" hide allowDecimals={false} /><YAxis type="category" dataKey="name" width={64} tick={{ ...TICK, fill: "#e6ebf0", fontSize: 13 }} tickLine={false} axisLine={false} />
          <Tooltip {...TOOLTIP} />
          <Bar isAnimationActive={false} name="Incidents" dataKey="value" radius={[0, 3, 3, 0]}>
            {rows.map((r) => <Cell key={r.name} fill={SEVERITY_COLOR[r.severity]} />)}
            <LabelList dataKey="value" position="right" fill="#e6ebf0" fontSize={13} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

/** Grouped bars, baseline against Evidentia. `ratio` fixes the axis to 0-1 so small gaps are not exaggerated. */
export function EngineBars({ rows, ratio, label }: { rows: ({ name: string } & Record<Engine, number | null>)[]; ratio?: boolean; label: string }) {
  const show = (v: unknown) => (ratio ? score(v as number | null) : count(Number(v)));
  return (
    <div className="h-72" role="img" aria-label={label}>
      <ResponsiveContainer initialDimension={{ width: 600, height: 288 }}>
        <BarChart data={rows} margin={{ left: -14, right: 4, top: 18 }} barGap={2} barCategoryGap="24%">
          <CartesianGrid vertical={false} stroke="#303a45" /><XAxis dataKey="name" tick={TICK} tickLine={false} axisLine={{ stroke: "#303a45" }} interval={0} />
          <YAxis tick={TICK} tickLine={false} axisLine={false} domain={ratio ? [0, 1] : [0, "auto"]} allowDecimals={!!ratio} />
          <Tooltip {...TOOLTIP} formatter={(v) => show(v)} /><Legend formatter={legend} iconType="square" iconSize={10} />
          {(["baseline", "evidentia"] as const).map((e) => (
            <Bar isAnimationActive={false} key={e} name={engineName[e]} dataKey={e} fill={ENGINE_COLOR[e]} radius={[3, 3, 0, 0]} maxBarSize={44}>
              <LabelList dataKey={e} position="top" fill="#e6ebf0" fontSize={11} formatter={(v) => (ratio && typeof v === "number" ? v.toFixed(2) : v)} />
            </Bar>
          ))}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
