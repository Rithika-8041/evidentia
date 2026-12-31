"use client";
import Link from "next/link";
import { useEffect, useRef } from "react";
import type { EventDetail } from "@/types";
import { useApi } from "@/hooks/useApi";
import { dateTime, engineName, words } from "@/services/format";
import { Button, EngineTag, ErrorNote, Loading, SeverityTag, StatusText } from "@/components/ui";

/** Everything known about one event, including the original record it came from. */
export function EventDrawer({ pk, onClose }: { pk: number; onClose: () => void }) {
  const { data: e, error } = useApi<EventDetail>(`/events/${pk}`);
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => { if (dialog.current && !dialog.current.open) dialog.current.showModal?.(); }, []);
  const fields = e && [["Time", `${dateTime(e.timestamp)} UTC`], ["Account", e.username], ["Source address", e.source_ip], ["Destination", e.destination_ip], ["Resource", e.resource], ["Device", e.host]];
  return (
    <dialog ref={dialog} onClose={onClose} onClick={(c) => c.target === dialog.current && dialog.current?.close()} aria-label="Event details"
      className="m-0 ml-auto h-dvh max-h-none w-full max-w-[560px] overflow-y-auto border-l border-line bg-panel p-6 text-ink backdrop:bg-black/60">
      <div className="mb-4 flex items-start justify-between gap-4">
        <h2 className="id text-[19px]">{e?.event_id ?? "Event"}</h2><Button onClick={() => (dialog.current?.close ? dialog.current.close() : onClose())}>Close</Button>
      </div>
      <ErrorNote>{error}</ErrorNote>{!e && !error && <Loading />}
      {e && fields && <>
        <p className="mb-3 text-[17px]">{words(e.event_type)} <StatusText value={e.status} /></p>
        <dl className="grid grid-cols-[130px_1fr] gap-y-1.5 text-sm">{fields.map(([k, v]) => <div key={k} className="contents"><dt className="text-soft">{k}</dt><dd className={v ? "break-all" : "text-soft"}>{v ?? "not recorded"}</dd></div>)}</dl>
        {e.normalisation_notes.length > 0 && <p className="mt-3 text-sm text-soft">Processing notes: {e.normalisation_notes.join("; ")}.</p>}
        <h3 className="mt-6 mb-1">Original record</h3>
        {e.original ? <>
          <p className="mb-2 text-sm text-soft">Row {e.original.row_number} of {e.original.source_file}{e.original.file_sha256 && <>, SHA-256 <span className="id">{e.original.file_sha256.slice(0, 16)}…</span></>}</p>
          <pre className="overflow-x-auto rounded border border-line bg-ground p-3 font-mono text-[13px] leading-relaxed">{JSON.stringify(e.original.content, null, 2)}</pre>
        </> : <p className="text-sm text-soft">Your role can&apos;t open original records.</p>}
        {e.findings.map((f) => (
          <section key={f.engine} className="mt-6">
            <h3 className="mb-1"><EngineTag engine={f.engine} /></h3>
            {!f.alerts.length && <p className="text-sm text-soft">{engineName[f.engine]} did not flag this event.</p>}
            {f.alerts.map((a) => (
              <div key={a.id} className="border-t border-line py-2.5 text-sm">
                <p className="mb-1 flex justify-between gap-3"><span className="font-medium">{words(a.rule)}</span><SeverityTag value={a.severity} /></p><p className="text-soft">{a.explanation}</p>
              </div>
            ))}
            {f.incidents.map((i) => <Link key={i.id} href={`/incidents/${i.id}`} className="text-sm text-link underline">{i.suppressed ? "In reviewed group" : "In incident"} {i.incident_id}</Link>)}
          </section>
        ))}
      </>}
    </dialog>
  );
}
