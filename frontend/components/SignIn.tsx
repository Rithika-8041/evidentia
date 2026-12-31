"use client";
import { useState, type FormEvent } from "react";
import { EvidenceField } from "@/components/EvidenceField";
import { Button, ErrorNote } from "@/components/ui";
import { useAction } from "@/hooks/useApi";
import { useAuth } from "@/hooks/useAuth";
import { api } from "@/services/api";

export function SignIn({ setup, needsCode = false }: { setup: boolean; needsCode?: boolean }) {
  const { refresh } = useAuth();
  const { busy, error, run } = useAction();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const submit = (e: FormEvent) => {
    e.preventDefault();
    run("sign-in", async () => { await api.post(setup ? "/auth/setup" : "/auth/login", { username: username.trim(), password, ...(setup && needsCode && { setup_code: code.trim() }) }); await refresh(); });
  };
  return (
    <main className="relative isolate grid min-h-svh lg:grid-cols-[1fr_minmax(440px,38%)]">
      <div className="relative hidden overflow-hidden lg:block"><EvidenceField /></div>
      <div className="flex flex-col justify-center bg-ground px-8 py-14 sm:px-14">
      <p className="mb-10 font-display text-[64px] leading-none font-black">EVIDENTIA</p>
      <h1 className="text-[30px]!">{setup ? "Create your account" : "Sign in"}</h1>
      {setup && <p className="mt-1 text-soft">You only do this once. Afterwards you sign in with this name and password.</p>}
      <form onSubmit={submit} className="mt-5 space-y-4">
        <label className="block"><span className="mb-1 block text-sm text-soft">Username</span><input className="w-full" autoComplete="username" autoCapitalize="none" required minLength={2} maxLength={40} pattern="[A-Za-z0-9._\-]+" title="Letters, numbers, dots, dashes and underscores" value={username} onChange={(e) => setUsername(e.target.value)} /></label>
        <label className="block"><span className="mb-1 block text-sm text-soft">Password{setup && ", at least 8 characters"}</span><input className="w-full" type="password" autoComplete={setup ? "new-password" : "current-password"} required minLength={setup ? 8 : 1} maxLength={200} value={password} onChange={(e) => setPassword(e.target.value)} /></label>
        {setup && needsCode && <label className="block"><span className="mb-1 block text-sm text-soft">Setup code, from the server settings</span><input className="w-full" type="password" autoComplete="off" required maxLength={200} value={code} onChange={(e) => setCode(e.target.value)} /></label>}
        <ErrorNote>{error}</ErrorNote>
        <Button kind="primary" type="submit" busy={!!busy} className="w-full py-2.5 text-[15px]">{setup ? "Create account" : "Sign in"}</Button>
      </form>
      </div>
    </main>
  );
}
