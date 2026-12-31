"use client";
import { useState } from "react";
import type { Dataset, FlowAnalysis } from "@/types";
import { api } from "@/services/api";
import { count, score, sentence } from "@/services/format";
import { useAction, useApi } from "@/hooks/useApi";
import { Button, ErrorNote, Panel, Table } from "@/components/ui";

/** Network-flow datasets have their own features and models, apart from the authentication engines. */
export function FlowPanel({ dataset }: { dataset: Dataset }) {
  const [result, setResult] = useState<FlowAnalysis>();
  const { busy, error, run } = useAction();
  const { data } = useApi<{ total: number; items: { id: number; row_number: number; features: Record<string, number> }[] }>(`/datasets/${dataset.id}/flows?page_size=20`);
  const names = Object.keys(data?.items[0]?.features ?? {});
  return (
    <div className="space-y-5">
      <Panel title={`${dataset.quality.adapter} network flows`} aside={`${count(dataset.event_count)} flows`}>
        <p className="mb-4 max-w-[75ch] text-soft">Flow records have no accounts or logins, so the two investigation engines don&apos;t apply. Flow analysis trains a separate model on 70% of these rows and scores it on the other 30%.</p>
        <Button kind="primary" busy={!!busy} onClick={() => run("a", async () => setResult(await api.post<FlowAnalysis>(`/datasets/${dataset.id}/flows/analyse`)))}>{busy ? "Training and scoring" : "Analyse flows"}</Button>
        <ErrorNote>{error}</ErrorNote>
      </Panel>
      {result && <div className="grid gap-5 xl:grid-cols-2">
        <Panel title="Results on held-out flows" aside={`${count(result.train_flows)} training, ${count(result.test_flows)} test`}>
          <Table label="Flow model results" head={["Method", "Precision", "Recall", "F1", "False positives", "Missed"]}>
            {Object.entries(result.models).map(([n, m]) => <tr key={n} className="num"><td>{sentence(n)}</td><td>{score(m.precision)}</td><td>{score(m.recall)}</td><td>{score(m.f1)}</td><td>{m.confusion.fp}</td><td>{m.confusion.fn}</td></tr>)}
          </Table>
          <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-soft">{result.caveats.map((c) => <li key={c}>{c}</li>)}</ul>
        </Panel>
        <Panel title="By traffic category (random forest)">
          <Table label="Flagged flows by category" head={["Category", "Test flows", "Flagged as attack"]}>{result.by_category.map((c) => <tr key={c.category} className="num"><td>{c.category}</td><td>{c.test_flows}</td><td>{c.flagged}</td></tr>)}</Table>
          <p className="mt-3 text-sm text-soft">Most useful features: {result.feature_importance.slice(0, 4).map((f) => `${f.feature.replaceAll("_", " ")} (${f.importance.toFixed(2)})`).join(", ")}.</p>
        </Panel>
      </div>}
      <Panel title="Flow features" aside="First 20 rows">
        <Table label="Flow rows" head={["Row", ...names.map(sentence)]}>{data?.items.map((r) => <tr key={r.id} className="num"><td>{r.row_number}</td>{names.map((n) => <td key={n}>{Number(r.features[n].toPrecision(5)).toLocaleString("en-US")}</td>)}</tr>)}</Table>
      </Panel>
    </div>
  );
}
