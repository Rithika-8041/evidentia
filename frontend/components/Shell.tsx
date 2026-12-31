"use client";
import { ArrowLeft, Database, FileText, GitCompareArrows, LayoutDashboard, MessagesSquare, ScanSearch, Settings } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import type { ReactNode } from "react";
import { useDataset } from "@/hooks/useDataset";
import { ErrorNote } from "@/components/ui";

const NAV = [["/dashboard", "Dashboard", LayoutDashboard], ["/data", "Data Explorer", Database], ["/incidents", "Incident Investigation", ScanSearch],
  ["/compare", "Engine Comparison", GitCompareArrows], ["/assistant", "AI Assistant", MessagesSquare], ["/reports", "Reports", FileText], ["/settings", "Settings", Settings]] as const;

/** Two linked marks: a raw signal and the record that verifies it. */
export const Mark = () => (
  <svg width="30" height="22" viewBox="0 0 30 22" aria-hidden><path d="M6 16 L23 6" stroke="#4cc9b9" strokeWidth="2" /><circle cx="6" cy="16" r="4" fill="#14181d" stroke="#e0a83e" strokeWidth="2" /><rect x="19" y="2" width="8" height="8" fill="#12a594" /></svg>
);

export function Shell({ children }: { children: ReactNode }) {
  const path = usePathname();
  const { datasets, dataset, select, error } = useDataset();
  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[232px_1fr]">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:bg-navy focus:p-3">Skip to content</a>
      <aside className="border-line bg-[#0f1a25] lg:sticky lg:top-0 lg:h-screen lg:border-r">
        <div className="px-5 pt-5 pb-4">
          <Link href="/" className="flex items-center gap-2.5 font-display text-[30px] leading-none font-extrabold"><Mark />Evidentia</Link>
          <p className="mt-1.5 text-[13px] leading-snug text-soft">From Raw Signals to Verified Evidence.</p>
        </div>
        <nav aria-label="Main" className="flex flex-wrap lg:block">
          {NAV.map(([href, label, Icon]) => {
            const active = path.startsWith(href);
            return <Link key={href} href={href} aria-current={active ? "page" : undefined} className={`flex items-center gap-3 px-5 py-2.5 transition-colors ${active ? "bg-navy font-medium text-ink shadow-[inset_3px_0_0_var(--color-teal)]" : "text-soft hover:text-ink"}`}><Icon size={18} aria-hidden className={active ? "text-tealink" : ""} />{label}</Link>;
          })}
        </nav>
        <div className="px-5 pt-4"><Link href="/" className="flex items-center gap-2 text-sm text-link hover:text-ink"><ArrowLeft size={16} aria-hidden />Back to simple view</Link></div>
        <div className="px-5 py-5">
          <label htmlFor="dataset" className="mb-1 block text-[13px] text-soft">Working dataset</label>
          <select id="dataset" className="w-full text-sm" value={dataset?.id ?? ""} disabled={!datasets?.length} onChange={(e) => select(Number(e.target.value))}>
            {!datasets?.length && <option value="">No datasets yet</option>}
            {datasets?.map((d) => <option key={d.id} value={d.id}>#{d.id} {d.name}</option>)}
          </select>
        </div>
      </aside>
      <main id="main" className="mx-auto w-full max-w-[1480px] px-5 py-7 lg:px-9"><ErrorNote>{error}</ErrorNote>{children}</main>
    </div>
  );
}
