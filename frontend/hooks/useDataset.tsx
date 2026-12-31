"use client";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import type { Dataset, Engine } from "@/types";
import { api } from "@/services/api";
import { useApi } from "@/hooks/useApi";

interface Value {
  datasets: Dataset[] | undefined; dataset: Dataset | undefined; error: string | undefined;
  select: (id: number) => void; reload: () => void; runEngine: (engine: Engine) => Promise<void>;
}
const Context = createContext<Value | null>(null);
const KEY = "evidentia-dataset";

export function DatasetProvider({ children }: { children: ReactNode }) {
  const { data: datasets, error, reload } = useApi<Dataset[]>("/datasets");
  const [id, setId] = useState<number | null>(null);
  useEffect(() => setId(Number(window.localStorage.getItem(KEY)) || null), []);
  const select = useCallback((next: number) => { setId(next); window.localStorage.setItem(KEY, String(next)); }, []);
  const [kept, setKept] = useState<Dataset[]>();
  useEffect(() => { if (datasets) setKept(datasets); }, [datasets]);
  const list = datasets ?? kept;
  const dataset = list?.find((d) => d.id === id) ?? list?.find((d) => d.kind === "auth_events") ?? list?.[0];
  const datasetId = dataset?.id;
  const runEngine = useCallback(async (engine: Engine) => {
    await api.post("/runs", { dataset_id: datasetId, engine });
    reload();
  }, [datasetId, reload]);
  const value = useMemo(() => ({ datasets: list, dataset, error, select, reload, runEngine }), [list, dataset, error, select, reload, runEngine]);
  return <Context.Provider value={value}>{children}</Context.Provider>;
}

export function useDataset() {
  const value = useContext(Context);
  if (!value) throw new Error("useDataset needs a DatasetProvider");
  return value;
}
