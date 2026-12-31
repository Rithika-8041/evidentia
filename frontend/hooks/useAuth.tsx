"use client";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api } from "@/services/api";

export interface AuthStatus { user: { name: string; role: string } | null; needs_setup: boolean; needs_setup_code?: boolean }
interface Value { status?: AuthStatus; error?: string; refresh: () => Promise<void>; signOut: () => Promise<void> }
const Context = createContext<Value | null>(null);

/** The session itself is a cookie that scripts can't read. This only knows who is signed in. */
export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<{ status?: AuthStatus; error?: string }>({});
  const refresh = useCallback(async () => {
    try { setState({ status: await api.get<AuthStatus>("/auth/status") }); } catch (e) { setState({ error: (e as Error).message }); }
  }, []);
  const signOut = useCallback(async () => { try { await api.post("/auth/logout"); } finally { await refresh(); } }, [refresh]);
  useEffect(() => {
    refresh();
    window.addEventListener("evidentia-signed-out", refresh);
    return () => window.removeEventListener("evidentia-signed-out", refresh);
  }, [refresh]);
  const value = useMemo(() => ({ ...state, refresh, signOut }), [state, refresh, signOut]);
  return <Context.Provider value={value}>{children}</Context.Provider>;
}
export function useAuth() {
  const value = useContext(Context);
  if (!value) throw new Error("useAuth needs an AuthProvider");
  return value;
}
