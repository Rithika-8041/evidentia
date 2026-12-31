"use client";
import Link from "next/link";
import type { ButtonHTMLAttributes, ReactNode } from "react";
import type { Engine, Severity } from "@/types";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
export const SEVERITY_COLOR: Record<Severity, string> = { critical: "#ff6f69", high: "#f58b4a", medium: "#f2b544", low: "#8fa9c0" };
export const ENGINE_COLOR: Record<Engine, string> = { baseline: "#6a8fd8", evidentia: "#12a594" };

export function PageHeader({ title, children, actions }: { title: string; children?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="max-w-[72ch]"><h1>{title}</h1>{children && <p className="mt-1 text-soft">{children}</p>}</div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}

export function Panel({ title, aside, children, className = "" }: { title?: string; aside?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`rounded-md bg-panel p-5 ${className}`}>
      {title && <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2"><h2>{title}</h2>{aside && <div className="text-sm text-soft">{aside}</div>}</div>}
      {children}
    </section>
  );
}

const BUTTON = {
  primary: "bg-teal text-[#04211d] font-semibold hover:bg-tealink disabled:bg-raised disabled:text-soft",
  plain: "border border-line bg-raised hover:border-soft disabled:text-soft",
};
export function Button({ kind = "plain", busy, className = "", children, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { kind?: keyof typeof BUTTON; busy?: boolean }) {
  return (
    <button type="button" {...rest} disabled={rest.disabled || busy} aria-busy={busy} className={`rounded px-3 py-1.5 text-sm transition-colors ${BUTTON[kind]} ${className}`}>
      {children}
    </button>
  );
}

/** Severity is always written out next to its colour. */
export function SeverityTag({ value }: { value: Severity }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap capitalize">
      <span aria-hidden className="size-2.5 rounded-[2px]" style={{ background: SEVERITY_COLOR[value] }} />{value}
    </span>
  );
}
const STATUS_COLOR: Record<string, string> = { success: "text-ok", failure: "text-warn", denied: "text-hot" };
export const StatusText = ({ value }: { value: string }) => <span className={STATUS_COLOR[value] ?? "text-ink"}>{value}</span>;

export function EngineTag({ engine }: { engine: Engine }) {
  return <span className="inline-flex items-center gap-1.5"><span aria-hidden className="size-2.5 rounded-full" style={{ background: ENGINE_COLOR[engine] }} />{engine === "baseline" ? "Baseline" : "Evidentia"}</span>;
}
export function EngineSwitch({ value, onChange }: { value: Engine; onChange: (e: Engine) => void }) {
  return (
    <div role="group" aria-label="Engine" className="flex rounded border border-line p-0.5">
      {(["baseline", "evidentia"] as const).map((e) => (
        <button key={e} type="button" aria-pressed={value === e} onClick={() => onChange(e)} className={`rounded-[3px] px-3 py-1 text-sm ${value === e ? "bg-navy text-ink" : "text-soft hover:text-ink"}`}><EngineTag engine={e} /></button>
      ))}
    </div>
  );
}

export const ErrorNote = ({ children }: { children?: ReactNode }) =>
  children ? <p role="alert" className="my-3 rounded border border-crit/60 bg-crit/10 px-3 py-2 text-sm">{children}</p> : null;
export const Loading = ({ what = "Loading" }: { what?: string }) => <p role="status" className="py-8 text-soft">{what}…</p>;
export function Empty({ title, children, href, action }: { title: string; children?: ReactNode; href?: string; action?: string }) {
  return (
    <div className="rounded-md border border-dashed border-line px-6 py-10">
      <h2>{title}</h2><p className="mt-1 max-w-[65ch] text-soft">{children}</p>
      {href && <Link href={href} className="mt-4 inline-block rounded bg-teal px-3 py-1.5 text-sm font-semibold text-[#04211d] hover:bg-tealink">{action}</Link>}
    </div>
  );
}
export function Table({ head, children, label }: { head: ReactNode[]; children: ReactNode; label: string }) {
  return (
    <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={label}>
      <table className="w-full border-collapse text-sm [&_td]:border-t [&_td]:border-line [&_td]:py-2 [&_td]:pr-4 [&_td]:align-top [&_th]:pr-4 [&_th]:pb-2">
        <thead><tr>{head.map((h, i) => <th key={i} scope="col">{h}</th>)}</tr></thead><tbody>{children}</tbody>
      </table>
    </div>
  );
}
