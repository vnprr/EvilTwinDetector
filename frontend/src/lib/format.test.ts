import { describe, expect, it } from "vitest";
import { byVerdict, dbm, ppm, score, ssid } from "./format";

describe("format", () => {
  it("shows scores out of 100, never as a percentage", () => {
    expect(score(0.865)).toBe("87/100");
  });

  it("signs clock skew and rounds RSSI", () => {
    expect(ppm(7.04)).toBe("+7.0 ppm");
    expect(ppm(-8.9)).toBe("-8.9 ppm");
    expect(dbm(-57.7)).toBe("-58 dBm");
    expect(dbm(null)).toBe("–");
  });

  it("names hidden networks and sorts the worst verdict first", () => {
    expect(ssid("")).toBe("<hidden>");
    const sorted = [{ status: "info" as const }, { status: "evil_twin" as const }].sort(byVerdict);
    expect(sorted[0].status).toBe("evil_twin");
  });
});
