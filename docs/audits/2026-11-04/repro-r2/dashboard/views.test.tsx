import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, waitFor } from "@testing-library/react";
import type { ReactElement } from "react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AccessPointView } from "../views/AccessPointView";
import { AlertsView } from "../views/AlertsView";
import { OverviewView } from "../views/OverviewView";

const out = (...parts: unknown[]) => process.stdout.write(`\n${parts.map((p) => (typeof p === "string" ? p : JSON.stringify(p))).join(" ")}\n`);

function mount(path: string, routes: { path: string; element: ReactElement }[]) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  return render(
    <QueryClientProvider client={qc}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
}

afterEach(() => vi.restoreAllMocks());

describe("review: real API at VITE_WIGUARD_API_BASE", () => {
  it("renders attacker SSID inside a copy-paste shell command", async () => {
    const { container } = mount("/aps/02:de:ad:be:ef:01", [{ path: "/aps/:bssid?", element: <AccessPointView /> }]);
    await waitFor(() => expect(container.textContent).toContain("wiguard enroll"), { timeout: 4000 });
    const code = [...container.querySelectorAll("code")].map((c) => c.textContent).find((t) => t?.startsWith("wiguard enroll"));
    out("ENROLL CMD:", code);
    out("FACTS:", [...container.querySelectorAll(".fact")].map((f) => f.textContent).join(" | "));
  });

  it("non-numeric alert id", async () => {
    const urls: string[] = [];
    const orig = globalThis.fetch;
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      urls.push(input instanceof Request ? input.url : String(input));
      return orig(input as RequestInfo, init);
    });
    const { container } = mount("/alerts/abc", [{ path: "/alerts/:alertId?", element: <AlertsView /> }]);
    await waitFor(() => expect(container.querySelector(".notice")).toBeTruthy(), { timeout: 4000 });
    out("URLS:", urls);
    out("NOTICE:", container.querySelector(".notice")?.textContent);
  });

  it("overview rows are not keyboard reachable", async () => {
    const { container } = mount("/", [{ path: "/", element: <OverviewView /> }]);
    await waitFor(() => expect(container.querySelectorAll("tbody tr").length).toBeGreaterThan(0), { timeout: 4000 });
    const row = container.querySelector("tbody tr") as HTMLElement;
    out("ROW tabIndex:", row.tabIndex, "links in tbody:", container.querySelectorAll("tbody a").length, "role:", row.getAttribute("role"));
  });
});
