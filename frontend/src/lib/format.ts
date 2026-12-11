import type { Verdict } from "./api";

export const VERDICT_LABEL: Record<Verdict, string> = {
  clean: "Clean",
  info: "Info",
  suspicious: "Suspicious",
  evil_twin: "Evil Twin",
};

const RANK: Record<Verdict, number> = { clean: 0, info: 1, suspicious: 2, evil_twin: 3 };

/** Most serious verdict first. */
export const byVerdict = (a: { status: Verdict }, b: { status: Verdict }) => RANK[b.status] - RANK[a.status];

/** Scores are shown out of 100, not as a percentage: they are not probabilities. */
export const score = (value: number) => `${Math.round(value * 100)}/100`;

export const ssid = (value: string | null | undefined) => value || "<hidden>";

export const dbm = (value: number | null) => (value == null ? "–" : `${Math.round(value)} dBm`);

export const ppm = (value: number | null) => (value == null ? "–" : `${value > 0 ? "+" : ""}${value.toFixed(1)} ppm`);

export const time = (epochSeconds: number) => new Date(epochSeconds * 1000).toLocaleString();
