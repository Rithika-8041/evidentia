"use client";
import { useState, type FormEvent } from "react";
import type { Dataset } from "@/types";
import { api } from "@/services/api";
import { sentence } from "@/services/format";
import { useAction, useApi } from "@/hooks/useApi";
import { Button, ErrorNote } from "@/components/ui";

const RATIOS = [["suspicious_ratio", "Suspicious share (%)", 40], ["benign_anomaly_ratio", "Benign anomalies (%)", 30], ["ambiguous_ratio", "Ambiguous (%)", 20], ["missing_host_ratio", "Missing device (%)", 30]] as const;

export function GenerateForm({ onCreated }: { onCreated: (d: Dataset) => void }) {
  const { data: scenarios } = useApi<Record<string, string[]>>("/datasets/scenarios");
  const [v, setV] = useState({ events: 2000, seed: 42, days: 14, suspicious_ratio: 12, benign_anomaly_ratio: 6, ambiguous_ratio: 3, missing_host_ratio: 3 });
  const [off, setOff] = useState<string[]>([]);
  const { busy, error, run } = useAction();
  const field = (key: keyof typeof v, label: string, min: number, max: number) => (
    <label key={key} className="block text-sm"><span className="mb-1 block text-soft">{label}</span><input type="number" required className="num w-full" min={min} max={max} value={v[key]} onChange={(e) => setV({ ...v, [key]: e.target.valueAsNumber })} /></label>
  );
  const submit = (e: FormEvent) => {
    e.preventDefault();
    run("generate", async () => {
      const body = { ...v, ...Object.fromEntries(RATIOS.map(([k]) => [k, v[k] / 100])), scenarios: Object.values(scenarios ?? {}).flat().filter((s) => !off.includes(s)) };
      onCreated(await api.post<Dataset>("/datasets/generate", scenarios ? body : { ...body, scenarios: undefined }));
    });
  };
  return (
    <form onSubmit={submit}>
      <div className="grid grid-cols-3 gap-3">{field("events", "Events", 200, 20000)}{field("seed", "Seed", 0, 899999)}{field("days", "Days", 5, 60)}</div>
      <details className="mt-3 text-sm"><summary className="text-link">Mix and scenarios</summary>
        <div className="mt-3 grid grid-cols-2 gap-3">{RATIOS.map(([k, l, max]) => field(k, l, 0, max))}</div>
        {Object.entries(scenarios ?? {}).map(([group, items]) => <fieldset key={group} className="mt-3"><legend className="mb-1 font-medium">{sentence(group)}</legend><div className="grid gap-x-4 gap-y-1 sm:grid-cols-2">{items.map((s) => <label key={s} className="flex items-center gap-2 text-soft"><input type="checkbox" checked={!off.includes(s)} onChange={() => setOff(off.includes(s) ? off.filter((x) => x !== s) : [...off, s])} />{sentence(s.replace(/^benign_/, ""))}</label>)}</div></fieldset>)}
      </details>
      <ErrorNote>{error}</ErrorNote><Button kind="primary" type="submit" busy={!!busy} className="mt-4">{busy ? "Generating" : "Generate dataset"}</Button>
    </form>
  );
}
