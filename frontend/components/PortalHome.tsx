"use client";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { EvidenceField } from "@/components/EvidenceField";
import GlyphPortal from "@/components/ui/glyph-portal";

const FACE = '"Big Shoulders Display"';

/** The word EVIDENTIA as a doorway. Scrolling, or the button, leads through a letter to `children`. */
export function PortalHome({ children }: { children: ReactNode }) {
  const [face, setFace] = useState<string | null>(null);
  const content = useRef<HTMLDivElement>(null);
  useEffect(() => {
    // The component freezes its font when it mounts, so the font has to be ready first.
    let done = false;
    const finish = (value: string) => { if (!done) { done = true; setFace(value); } };
    const timer = window.setTimeout(() => finish("Arial Black, Arial, sans-serif"), 1600);
    if (document.fonts?.load) document.fonts.load(`900 100px ${FACE}`, "EVIDENTIA").then((f) => finish(f.length ? FACE : "Arial Black, Arial, sans-serif"), () => finish("Arial, sans-serif"));
    else finish("Arial, sans-serif");
    return () => { done = true; clearTimeout(timer); };
  }, []);
  useEffect(() => {
    // "New report" links to /#upload and skips the opening.
    if (!face || window.location.hash !== "#upload") return;
    const id = requestAnimationFrame(() => requestAnimationFrame(() => content.current?.scrollIntoView({ block: "start" })));
    return () => cancelAnimationFrame(id);
  }, [face]);
  if (!face) return <div className="min-h-svh" />;
  return (
    <div data-portal>
      <GlyphPortal word="EVIDENTIA" fontFamily={face} fontWeight={900} scrollLength={2.2} enterLabel="Upload logs" background={<EvidenceField />}
        style={{ "--gp-paper": "#0d141b", "--gp-ink": "#eaf1f6", "--gp-field": "#0d141b", "--gp-foreground": "#eaf1f6" }}
        front={<p className="absolute inset-x-6 text-center text-[clamp(17px,1.7vw,23px)] text-soft" style={{ top: "calc(var(--gp-word-bottom, 60%) + 28px)" }}>From raw signals to verified evidence.</p>}>
        <div ref={content} id="upload" className="mx-auto w-full max-w-[940px] [overflow-wrap:break-word]">{children}</div>
      </GlyphPortal>
    </div>
  );
}
