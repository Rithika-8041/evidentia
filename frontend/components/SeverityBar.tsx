import type { Severity } from "@/types";
import { SEVERITIES, SEVERITY_COLOR } from "@/components/ui";

/** One block per finding, coloured by severity, so the mix is visible at a glance. */
export function SeverityBar({ counts, max = 24 }: { counts: Record<Severity, number>; max?: number }) {
  const blocks = SEVERITIES.flatMap((s) => Array<Severity>(counts[s]).fill(s));
  const text = SEVERITIES.filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`).join(", ") || "no findings";
  return <span role="img" aria-label={text} title={text} className="flex flex-wrap gap-[3px]">{blocks.slice(0, max).map((s, i) => <span key={i} className="h-3.5 w-2" style={{ background: SEVERITY_COLOR[s] }} />)}</span>;
}
