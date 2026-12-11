import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const out = (...parts: unknown[]) =>
  process.stdout.write(`\n${parts.map((p) => (typeof p === "string" ? p : JSON.stringify(p))).join(" ")}\n`);

class FakeSocket {
  static instances: FakeSocket[] = [];
  static OPEN = 1;
  readyState = 0;
  onopen?: () => void;
  onmessage?: (m: { data: string }) => void;
  onclose?: () => void;
  constructor(public url: string) {
    FakeSocket.instances.push(this);
  }
  open() {
    this.readyState = 1;
    this.onopen?.();
  }
  push(rows: unknown) {
    this.onmessage?.({ data: JSON.stringify(rows) });
  }
  close() {
    this.readyState = 3;
    this.onclose?.();
  }
}

let rows: { id: number }[] = [];
const requests: string[] = [];
const entry = (id: number) => ({
  id,
  observed_at: 1,
  kind: "detection",
  bssid: null,
  ssid: null,
  alert_id: null,
  message: `m${id}`,
  details: {},
});

beforeEach(() => {
  vi.useFakeTimers();
  FakeSocket.instances = [];
  requests.length = 0;
  vi.stubGlobal("WebSocket", FakeSocket);
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: Request) => {
      const url = new URL(input.url);
      requests.push(url.search);
      const after = Number(url.searchParams.get("after_id") ?? -1);
      const body = after >= 0 ? rows.filter((r) => r.id > after) : rows.slice(-200);
      return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
    }),
  );
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

async function flush() {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(0);
  });
}

describe("useLiveTimeline", () => {
  it("never reconnects the WebSocket after it closes once", async () => {
    rows = [1, 2, 3].map(entry);
    const { useLiveTimeline } = await import("../api/live");
    const { result } = renderHook(() => useLiveTimeline());
    await flush();
    expect(FakeSocket.instances.length).toBe(1);
    act(() => FakeSocket.instances[0].open());
    out("STATE after open:", result.current.state);
    act(() => FakeSocket.instances[0].close()); // e.g. API restarted
    out("STATE after close:", result.current.state);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_000);
    });
    out("SOCKETS created after 60 s:", FakeSocket.instances.length, "state:", result.current.state);
  });

  it("stops showing new entries when the database is recreated (ids restart)", async () => {
    rows = Array.from({ length: 50 }, (_, i) => entry(i + 1));
    const { useLiveTimeline } = await import("../api/live");
    const { result } = renderHook(() => useLiveTimeline());
    await flush();
    act(() => FakeSocket.instances[0].close());
    // sensor operator deletes the state DB and starts again: ids restart at 1
    rows = [1, 2, 3].map((id) => ({ ...entry(id), message: `new-db-${id}` }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
    });
    out("LAST REQUEST:", requests.at(-1), "entries:", result.current.entries.length, "has new-db rows:", result.current.entries.some((e) => e.message.startsWith("new-db")));
  });

  it("initial state label", async () => {
    rows = [];
    const { useLiveTimeline } = await import("../api/live");
    const { result } = renderHook(() => useLiveTimeline());
    out("INITIAL STATE:", result.current.state);
    await flush();
    out("STATE while socket connecting:", result.current.state, "first request:", requests[0]);
    expect(true).toBe(true);
  });
});
