"use client";
import { LogOut } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import type { ReactNode } from "react";
import { Mark, Shell } from "@/components/Shell";
import { SignIn } from "@/components/SignIn";
import { ErrorNote, Loading } from "@/components/ui";
import { DatasetProvider } from "@/hooks/useDataset";
import { AuthProvider, useAuth } from "@/hooks/useAuth";

/** Everyone signs in first. "/" and "/report" use the simple frame, all other pages the detailed one. */
export function Frame({ children }: { children: ReactNode }) {
  return <AuthProvider><Inside>{children}</Inside></AuthProvider>;
}

function Inside({ children }: { children: ReactNode }) {
  const path = usePathname();
  const { status, error } = useAuth();
  if (error) return <main className="mx-auto max-w-[640px] px-5 py-16"><h1>Evidentia</h1><ErrorNote>{error}</ErrorNote></main>;
  if (!status) return <main className="mx-auto max-w-[640px] px-5 py-16"><Loading /></main>;
  if (!status.user) return <SignIn setup={status.needs_setup} needsCode={status.needs_setup_code} />;
  if (path === "/" || path.startsWith("/report/")) return <Simple>{children}</Simple>;
  return <DatasetProvider><Shell>{children}</Shell></DatasetProvider>;
}

function Simple({ children }: { children: ReactNode }) {
  const { status, signOut } = useAuth();
  const home = usePathname() === "/";
  return (
    <>
      <header className={home ? "absolute inset-x-0 top-0 z-20" : "border-b border-line"}>
        <div className={`mx-auto flex flex-wrap items-center justify-between gap-3 px-5 py-4 ${home ? "sm:px-10" : "max-w-[1080px]"}`}>
          {home ? <Mark /> : <Link href="/" className="flex items-center gap-2.5 font-display text-[26px] leading-none font-extrabold"><Mark />Evidentia</Link>}
          <div className="flex items-center gap-6 text-soft"><Link href="/dashboard" className="hover:text-ink">Detailed view</Link><span>{status?.user?.name}</span><button type="button" className="flex items-center gap-1.5 hover:text-ink" onClick={signOut}><LogOut size={16} aria-hidden />Sign out</button></div>
        </div>
      </header>
      {home ? children : <main id="main" className="mx-auto max-w-[1080px] px-5 py-10">{children}</main>}
    </>
  );
}
