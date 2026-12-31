"use client";
import { useState, type FormEvent } from "react";
import type { Answer, Statement } from "@/types";
import { api } from "@/services/api";
import { useAction } from "@/hooks/useApi";
import { Button, ErrorNote } from "@/components/ui";

export function Citations({ ids, onOpen, limit = 6 }: { ids: string[]; onOpen: (id: string) => void; limit?: number }) {
  const [all, setAll] = useState(false);
  return (
    <span className="ml-1.5 inline-flex flex-wrap gap-1.5 align-baseline">
      {(all ? ids : ids.slice(0, limit)).map((id) => <button key={id} type="button" onClick={() => onOpen(id)} className="id text-link underline decoration-link/40 underline-offset-2 hover:decoration-link">{id}</button>)}
      {!all && ids.length > limit && <button type="button" onClick={() => setAll(true)} className="text-sm text-soft underline">{ids.length - limit} more</button>}
    </span>
  );
}

export function Statements({ title, items, onOpen }: { title: string; items: Statement[]; onOpen: (id: string) => void }) {
  if (!items.length) return null;
  return <div className="mt-3"><h3>{title}</h3><ul className="mt-1 space-y-1.5">{items.map((s, i) => <li key={i}>{s.text}<Citations ids={s.events} onOpen={onOpen} /></li>)}</ul></div>;
}
const Lines = ({ title, items }: { title: string; items: string[] }) => items.length ? <div className="mt-3"><h3>{title}</h3><ul className="mt-1 list-disc space-y-1 pl-5">{items.map((s) => <li key={s}>{s}</li>)}</ul></div> : null;

export function AssistantPanel({ incidentPk, suggestions, onOpenEvent }: { incidentPk: number; suggestions: string[]; onOpenEvent: (pk: number) => void }) {
  const [answers, setAnswers] = useState<Answer[]>([]);
  const [question, setQuestion] = useState("");
  const { busy, error, run } = useAction();
  const ask = (text: string) => run("ask", async () => {
    const answer = await api.post<Answer>("/assistant/ask", { incident_pk: incidentPk, question: text });
    setAnswers((a) => [answer, ...a]);
    setQuestion("");
  });
  const submit = (e: FormEvent) => { e.preventDefault(); if (question.trim().length >= 3) ask(question.trim()); };
  return (
    <div>
      <form onSubmit={submit} className="flex gap-2">
        <label htmlFor="question" className="sr-only">Question about this incident</label>
        <input id="question" className="flex-1" maxLength={500} placeholder="Ask about this incident, an address or an event ID" value={question} onChange={(e) => setQuestion(e.target.value)} />
        <Button kind="primary" type="submit" busy={busy === "ask"} disabled={question.trim().length < 3}>{busy ? "Checking records" : "Ask"}</Button>
      </form>
      <div className="mt-2.5 flex flex-wrap gap-2">{suggestions.map((s) => <button key={s} type="button" disabled={!!busy} onClick={() => ask(s)} className="rounded border border-line px-2.5 py-1 text-[13px] text-soft hover:border-soft hover:text-ink">{s}</button>)}</div>
      <ErrorNote>{error}</ErrorNote>
      <div aria-live="polite">{answers.map((a, n) => {
        const open = (id: string) => { const hit = a.citations.find((c) => c.event_id === id); if (hit) onOpenEvent(hit.event_pk); };
        return (
          <article key={answers.length - n} className="mt-5 border-t border-line pt-4">
            <p className="text-sm text-soft">{a.question}</p><p className="mt-1 text-[16px] font-medium">{a.lead}</p>
            <Statements title="Facts in the records" items={a.facts} onOpen={open} /><Statements title="Possible interpretations" items={a.interpretations} onOpen={open} />
            <Lines title="Not known from this evidence" items={a.unknowns} /><Lines title="Next steps" items={a.next_steps} />
            <p className="mt-3 text-[13px] text-soft">{a.fallback_reason ?? `Answered by ${a.provider}. Every cited event was checked against the records.`}
              {a.verification.removed_statements > 0 && ` ${a.verification.removed_statements} unsupported statement(s) were removed.`}</p>
          </article>
        );
      })}</div>
    </div>
  );
}
