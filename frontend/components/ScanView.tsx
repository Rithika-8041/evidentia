"use client";
import { FileText } from "lucide-react";

/** Shown while the server works. It names the files but claims no progress, because the browser doesn't know any. */
export function ScanView({ names }: { names: string[] }) {
  return (
    <div role="status" aria-label="Creating your report">
      <h1 className="text-[clamp(38px,5vw,60px)]!">Reading your logs</h1>
      <p className="mt-2 text-[17px] text-soft">Looking for events that belong together. Large files can take up to a minute.</p>
      <ul className="mt-6 flex flex-wrap gap-2.5">{names.map((n) => <li key={n} className="flex items-center gap-2 rounded bg-raised px-3 py-1.5"><FileText size={16} className="text-tealink" aria-hidden />{n}</li>)}</ul>
      <div className="mt-8 space-y-3.5" aria-hidden>
        {[72, 58, 66, 44].map((w, i) => (
          <div key={w} className="rise" style={{ animationDelay: `${i * 0.22}s` }}>
            <div className="sweep flex h-[74px] items-center gap-5 rounded-md border border-line bg-panel px-5" style={{ ["--delay" as string]: `${i * 0.25}s` }}>
              <span className="scan size-3.5 bg-line" style={{ animation: `scanline 1.7s ${i * 0.25}s infinite` }} />
              <span className="h-4 rounded-sm bg-raised" style={{ width: `${w}%` }} />
            </div>
          </div>))}
      </div>
    </div>
  );
}
