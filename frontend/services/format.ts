/** Formatting helpers. All times are shown in UTC, the zone in which the engines evaluate them. */
const date = new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", day: "2-digit", month: "short" });
const clock = new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });

export const day = (iso: string) => date.format(new Date(iso));
export const time = (iso: string) => clock.format(new Date(iso));
export const dateTime = (iso: string) => `${day(iso)}, ${time(iso)}`;
export const count = (n: number) => n.toLocaleString("en-US");
/** null means the metric is undefined for this data. It must not be shown as 0. */
export const score = (n: number | null | undefined) => (n === null || n === undefined ? "n/a" : n.toFixed(3));
export const words = (s: string) => s.replaceAll("_", " ");
export const sentence = (s: string) => words(s).replace(/^./, (c) => c.toUpperCase()).replace(/\b(ml|ip)\b/gi, (x) => x.toUpperCase());
export const plural = (n: number, word: string) => `${count(n)} ${word}${n === 1 ? "" : "s"}`;
export const engineName = { baseline: "Baseline", evidentia: "Evidentia" } as const;

export function duration(from: string, to: string) {
  const s = Math.round((+new Date(to) - +new Date(from)) / 1000);
  return s < 60 ? `${s} s` : s < 3600 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`;
}
