import { describe, expect, it } from "vitest";
import { estimateSavings } from "../src/estimate.js";

describe("estimateSavings", () => {
  it("computes same-size savings at equal minutes for Linux 2 vCPU", () => {
    const r = estimateSavings({ minutes: { "linux-x64-2": 10_000 } });
    expect(r.sameSizeEqualMinutes).toEqual({
      githubMonthlyUsd: 60,
      blinkMonthlyUsd: 20,
      monthlySavingsUsd: 40,
      annualSavingsUsd: 480,
      savingsPercent: 66.7,
    });
    expect(r.buckets[0]?.blinkLabel).toBe("blink");
  });

  it("computes the blink-4vcpu upgrade with the measured 1.63x speedup", () => {
    const r = estimateSavings({ minutes: { "linux-x64-2": 10_000 }, hourlyEngUsd: 100 });
    const up = r.upgradeTo4vcpu;
    expect(up.applicable).toBe(true);
    expect(up.speedupFactor).toBe(1.63);
    expect(up.githubMonthlyUsd).toBe(60);
    // 10000 / 1.63 * 0.004 = 24.54
    expect(up.blink4vcpuMonthlyUsd).toBe(24.54);
    expect(up.monthlySavingsUsd).toBe(35.46);
    expect(up.savingsPercent).toBe(59.1);
    expect(up.ciHoursSavedPerMonth).toBe(64.4);
    expect(up.estimatedEngValueMonthlyUsd).toBe(6441.72);
  });

  it("sums multiple buckets and ignores sizes that are not live", () => {
    const r = estimateSavings({
      minutes: { "linux-x64-8": 1000, "linux-arm64-4": 1000, "windows-x64-2": 500, "linux-x64-32": 10, "linux-x64-4": 0 },
    });
    expect(r.totalMonthlyMinutes).toBe(2000);
    expect(r.ignoredBuckets.sort()).toEqual(["linux-x64-32", "windows-x64-2"]);
    expect(r.sameSizeEqualMinutes.githubMonthlyUsd).toBe(30); // 22 + 8
    expect(r.sameSizeEqualMinutes.blinkMonthlyUsd).toBe(9.9); // 7.3 + 2.6
    expect(r.upgradeTo4vcpu.applicable).toBe(false);
  });

  it("reports free credit minutes", () => {
    const r = estimateSavings({ minutes: {} });
    expect(r.freeCredit).toEqual({ creditUsd: 10, linux2vcpuMinutes: 5000, linux4vcpuMinutes: 2500 });
    expect(r.evidence).toContain("1.63x");
  });
});
