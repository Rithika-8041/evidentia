"use client";
import { useDataset } from "@/hooks/useDataset";
import { useAction } from "@/hooks/useApi";
import { Button, ErrorNote } from "@/components/ui";
import { engineName } from "@/services/format";

/** Runs an engine on the working dataset. `onDone` lets the page reload its own data. */
export function RunButtons({ onDone }: { onDone?: () => void }) {
  const { dataset, runEngine } = useDataset();
  const { busy, error, run } = useAction();
  if (dataset?.kind !== "auth_events") return null;
  return (
    <div>
      <div className="flex gap-2">
        {(["baseline", "evidentia"] as const).map((e) => (
          <Button key={e} kind={dataset.latest_runs?.[e] ? "plain" : "primary"} busy={busy === e} disabled={!!busy} onClick={async () => { if (await run(e, () => runEngine(e))) onDone?.(); }}>
            {busy === e ? `Running ${engineName[e]}` : `${dataset.latest_runs?.[e] ? "Run again:" : "Run"} ${engineName[e]}`}
          </Button>
        ))}
      </div>
      <ErrorNote>{error}</ErrorNote>
    </div>
  );
}
