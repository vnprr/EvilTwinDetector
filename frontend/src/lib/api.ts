// Read-only client for the WiGuard API (backend/wiguard/api). Types mirror backend/wiguard/api/schemas.py.

export const API = (import.meta.env.VITE_WIGUARD_API ?? "http://127.0.0.1:8765").replace(/\/$/, "");

export type Verdict = "clean" | "info" | "suspicious" | "evil_twin";

export type AccessPoint = {
  bssid: string;
  ssid: string;
  channels: number[];
  frames: number;
  avg_rssi_dbm: number | null;
  clock_skew_ppm: number | null;
  status: Verdict;
  open_alert_id: number | null;
  role: "suspect" | "target" | null;
  trusted: boolean;
};

export type Signal = { name: string; severity: "low" | "medium" | "high"; message: string };

export type Evidence = { module: string; bssid: string; strength: number; signals: Signal[] };

export type Alert = {
  id: number;
  bssid: string;
  ssid: string;
  status: "open" | "resolved";
  classification: Exclude<Verdict, "clean">;
  role: "suspect" | "target";
  score: number;
  modules: string[];
  explanation: string;
  first_seen: number;
  last_seen: number;
  evidence: Evidence[];
};

export type TimelineEntry = { id: number; observed_at: number; kind: string; message: string };

export type SensorStatus = {
  state: "online" | "stale" | "replay" | "failed" | "unknown";
  age_seconds: number | null;
  detail: string;
  status: Record<string, unknown> | null;
};

export type TrustedProfiles = {
  path: string;
  profiles: { bssid: string; ssid: string; frames: number; clock_skew_ppm: number | null }[];
  error: string | null;
};

export async function get<T>(path: string): Promise<T> {
  const response = await fetch(`${API}/api${path}`);
  if (!response.ok) throw new Error(`${response.status} ${response.statusText}: ${path}`);
  return response.json() as Promise<T>;
}
