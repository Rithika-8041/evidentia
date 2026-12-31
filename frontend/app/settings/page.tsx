"use client";
import { useState } from "react";
import { Button, EngineSwitch, ErrorNote, Loading, PageHeader, Panel, Table } from "@/components/ui";
import type { Engine } from "@/types";
import { useAction, useApi } from "@/hooks/useApi";
import { useDataset } from "@/hooks/useDataset";
import { api } from "@/services/api";
import { count, dateTime, engineName, score, sentence } from "@/services/format";

type Config = { [key: string]: number | string | string[] | Config };
interface Info { user: { name: string; role: string; permissions: string[] }; auth_mode: string; limits: { max_upload_mb: number; max_rows: number }; assistant: { provider: string; model: string | null; adapter: boolean }; defaults: Record<Engine, Config> }
interface Model { selected: string; trained_at: string; caveat: string; split: Record<string, number | string>; models: Record<string, { threshold: number; validation: Record<string, number>; test: Record<string, number> }> }
interface Audit { id: number; at: string; actor: string; role: string; action: string; target: string | null }
const OPTIONS: Record<string, string[]> = { group_by: ["account", "source_ip", "time_only"], min_incident_severity: ["low", "medium", "high"], ml_model: ["auto", "logistic_regression", "random_forest", "off"] };

function Fields({ value, onChange }: { value: Config; onChange: (v: Config) => void }) {
  const set = (k: string, v: Config[string]) => onChange({ ...value, [k]: v });
  const nested = Object.entries(value).filter(([, v]) => typeof v === "object" && !Array.isArray(v)) as [string, Config][];
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">{Object.entries(value).filter(([k]) => !nested.some(([n]) => n === k)).map(([k, v]) => (
        <label key={k} className={`text-sm ${Array.isArray(v) ? "sm:col-span-2 xl:col-span-3" : ""}`}><span className="mb-1 block text-soft">{sentence(k)}</span>
          {Array.isArray(v) ? <input className="w-full" value={v.join(", ")} onChange={(e) => set(k, e.target.value.split(",").map((x) => x.trimStart()))} />
            : OPTIONS[k] ? <select className="w-full" value={v as string} onChange={(e) => set(k, e.target.value)}>{OPTIONS[k].map((o) => <option key={o} value={o}>{sentence(o)}</option>)}</select>
              : <input type="number" step="any" className="num w-full" value={Number.isNaN(v) ? "" : (v as number)} onChange={(e) => set(k, e.target.valueAsNumber)} />}</label>))}</div>
      {nested.map(([k, v]) => <fieldset key={k} className="mt-4 border-t border-line pt-3"><legend className="pr-3 font-medium">{sentence(k)}</legend><Fields value={v} onChange={(n) => set(k, n)} /></fieldset>)}
    </>
  );
}

function EngineConfig({ defaults }: { defaults: Record<Engine, Config> }) {
  const { dataset, reload } = useDataset();
  const [engine, setEngine] = useState<Engine>("evidentia");
  const [config, setConfig] = useState(defaults);
  const [done, setDone] = useState("");
  const { busy, error, run } = useAction();
  return (
    <Panel title="Engine settings" aside={<EngineSwitch value={engine} onChange={setEngine} />}>
      <p className="mb-4 max-w-[80ch] text-sm text-soft">Defaults were tuned for both engines on the same calibration logs. Changes here apply to the run you start below. The buttons on other pages always use the defaults.</p>
      <Fields value={config[engine]} onChange={(v) => setConfig({ ...config, [engine]: v })} />
      <ErrorNote>{error}</ErrorNote>
      <div className="mt-5 flex flex-wrap items-center gap-3"><Button kind="primary" busy={!!busy} disabled={dataset?.kind !== "auth_events"} onClick={async () => { setDone(""); if (await run("run", async () => { const r = await api.post<{ id: number; incident_count: number }>("/runs", { dataset_id: dataset!.id, engine, config: config[engine] }); setDone(`Run ${r.id} finished with ${count(r.incident_count)} incidents. Other pages now show it.`); })) reload(); }}>{busy ? "Running" : `Run ${engineName[engine]} with these settings`}</Button>
        <Button onClick={() => setConfig({ ...config, [engine]: defaults[engine] })}>Restore defaults</Button><span role="status" className="text-sm text-ok">{done}</span></div>
    </Panel>
  );
}

export default function SettingsPage() {
  const { data: info, error } = useApi<Info>("/settings");
  const { data: model, reload: reloadModel } = useApi<Model>(info ? "/model" : null);
  const { data: audit } = useApi<Audit[]>(info?.user.permissions.includes("audit") ? "/audit?limit=40" : null);
  const { busy, error: failed, run } = useAction();
  return (
    <>
      <PageHeader title="Settings" /><ErrorNote>{error}</ErrorNote>
      <div className="grid gap-5">
        <Panel title="Access">
          {info && <p>Signed in as {info.user.name}, role {info.user.role}. {info.auth_mode === "disabled" && <span className="text-warn">Authentication is off. That is fine on your own computer, but don&apos;t expose this server to a network.</span>}</p>}
        </Panel>
        {info && <EngineConfig defaults={info.defaults} />}
        <Panel title="Detection model" aside={model && `Trained ${dateTime(model.trained_at)} UTC`}>
          {model ? <><Table label="Model scores" head={["Model", "Split", "Precision", "Recall", "F1", "Average precision"]}>{Object.entries(model.models).flatMap(([n, m]) => (["validation", "test"] as const).map((s) => <tr key={n + s} className="num"><td>{sentence(n)}{n === model.selected && " (in use)"}</td><td>{s}</td>{["precision", "recall", "f1", "average_precision"].map((k) => <td key={k}>{score(m[s][k])}</td>)}</tr>))}</Table>
            <p className="mt-3 max-w-[80ch] text-sm text-soft">{model.split.train_logs} logs for training, {model.split.validation_logs} for choosing the model and {model.split.test_logs} for the test. Whole logs are kept on one side of the split. {model.caveat}</p>
            <ErrorNote>{failed}</ErrorNote><Button className="mt-3" busy={!!busy} disabled={!info?.user.permissions.includes("train")} onClick={() => run("train", async () => { await api.post("/model/retrain"); reloadModel(); })}>{busy ? "Training, about 15 seconds" : "Retrain"}</Button></> : <Loading what="Training or loading the model" />}
        </Panel>
        <Panel title="Language model"><p className="max-w-[80ch] text-sm">{info?.assistant.provider === "none" ? "None connected. The assistant works from the records alone. To add one, set EVIDENTIA_LLM_PROVIDER and EVIDENTIA_LLM_MODEL in backend/.env and restart. The README covers Ollama, Hugging Face models and LoRA adapters." : `${info?.assistant.provider}: ${info?.assistant.model}${info?.assistant.adapter ? " with a LoRA adapter" : ""}`}</p></Panel>
        {audit && <Panel title="Audit log" aside="Latest 40"><div className="max-h-96 overflow-y-auto"><Table label="Audit log" head={["Time (UTC)", "User", "Action", "Target"]}>{audit.map((a) => <tr key={a.id}><td className="num whitespace-nowrap">{dateTime(a.at)}</td><td>{a.actor} ({a.role})</td><td>{a.action}</td><td>{a.target ?? "–"}</td></tr>)}</Table></div></Panel>}
      </div>
    </>
  );
}
