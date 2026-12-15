/**
 * Public BlinkVM prices and the published benchmark, as listed on https://blinkvm.dev and
 * GET https://api.blinkvm.dev/api/v1/pricing (prices approved 2026-12-10).
 *
 * GitHub-hosted baseline prices are GitHub's published per-minute rates for standard and larger
 * Linux runners on private repositories.
 */

export type Platform = "linux-x64" | "linux-arm64";
export type Vcpus = 2 | 4 | 8 | 16;

/** Hosted sizes that are live today: Linux x64 and arm64, 2 to 16 vCPU. */
export const LIVE_VCPUS: readonly Vcpus[] = [2, 4, 8, 16];
export const PLATFORMS: readonly Platform[] = ["linux-x64", "linux-arm64"];

export const BLINK_PER_MINUTE_USD: Record<Platform, Record<Vcpus, number>> = {
  "linux-x64": { 2: 0.002, 4: 0.004, 8: 0.0073, 16: 0.014 },
  "linux-arm64": { 2: 0.0016, 4: 0.0026, 8: 0.0046, 16: 0.0086 },
};

export const GITHUB_PER_MINUTE_USD: Record<Platform, Record<Vcpus, number>> = {
  "linux-x64": { 2: 0.006, 4: 0.012, 8: 0.022, 16: 0.042 },
  "linux-arm64": { 2: 0.005, 4: 0.008, 8: 0.014, 16: 0.026 },
};

export const RUNNER_LABELS: Record<Platform, Record<Vcpus, string>> = {
  "linux-x64": { 2: "blink", 4: "blink-4vcpu", 8: "blink-8vcpu", 16: "blink-16vcpu" },
  "linux-arm64": { 2: "blink-arm64", 4: "blink-arm64-4vcpu", 8: "blink-arm64-8vcpu", 16: "blink-arm64-16vcpu" },
};

/** One-time trial credit for new accounts. */
export const FREE_CREDIT_USD = 10;

/** Published head-to-head race (https://github.com/blink-new/blinkvm/tree/main/benchmarks). */
export const BENCHMARK = {
  measuredAt: "2026-12-10",
  projects: 21,
  jobsPerSide: 120,
  wallSpeedup: 1.63,
  medianProjectWallSpeedup: 1.51,
  runSpeedup: 1.75,
  blinkLabel: "blink-4vcpu",
  blinkVcpus: 4,
  blinkPerMinuteUsd: 0.004,
  githubLabel: "ubuntu-latest",
  githubVcpus: 2,
  githubPerMinuteUsd: 0.006,
  blinkCostUsd: 0.63,
  githubCostUsd: 2.02,
  costSavingsPercent: 68.9,
  summary:
    "blink-4vcpu ($0.004/min) finished 1.63x faster in aggregate wall time at 69% lower cost than GitHub-hosted 2-core ubuntu-latest ($0.006/min), across 120 jobs per side in 21 open-source repositories, measured 2026-12-10. Same-size 2 vCPU (blink, $0.002/min) is 67% cheaper per minute than GitHub-hosted 2-core. Actual speedup varies by workload.",
} as const;

export const SCOPE = {
  live: "Linux x64 and Linux arm64, 2 to 16 vCPU (Ubuntu 26.04 image matching ubuntu-latest).",
  notYetEnabled: "GPU, Windows, and 32 or 64 vCPU sizes are not yet enabled. macOS is waitlist only. US jobs cache to a per-team S3 cache in us-east-2 and EU-pinned jobs use GitHub's cache, so actions/cache works unchanged.",
} as const;

export function bucketKey(platform: Platform, vcpus: Vcpus): string {
  return `${platform}-${vcpus}`;
}

export function parseBucket(key: string): { platform: Platform; vcpus: Vcpus } | null {
  const m = /^(linux-x64|linux-arm64)-(\d+)$/.exec(key);
  if (!m) return null;
  const vcpus = Number(m[2]) as Vcpus;
  if (!LIVE_VCPUS.includes(vcpus)) return null;
  return { platform: m[1] as Platform, vcpus };
}

export const BUCKET_KEYS: readonly string[] = PLATFORMS.flatMap((p) => LIVE_VCPUS.map((v) => bucketKey(p, v)));
