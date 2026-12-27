/**
 * Public BlinkVM prices and the current CI benchmark, as listed on https://blinkvm.dev and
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

/**
 * The CI benchmark on https://blinkvm.dev/benchmarks/ (every job: https://blinkvm.dev/benchmarks/ci-suite.json): three
 * public builds from RunsOn's benchmark, cold, medians of 5 runs, on 4 vCPU Linux x64 on both sides. The 2026-12-10
 * 21-repository race this replaced is retired; never quote it.
 */
export const BENCHMARK = {
  measuredAt: "2026-12-17",
  builds: ["aome510/spotify-player", "anomalyco/opencode", "PostHog/posthog"],
  runsPerRunner: 5,
  blinkLabel: "blink-4vcpu",
  blinkVcpus: 4,
  blinkPerMinuteUsd: 0.004,
  githubLabel: "ubuntu-latest",
  githubVcpus: 4,
  githubPerMinuteUsd: 0.012,
  blinkSeconds: 489,
  githubSeconds: 1151,
  wallSpeedup: 2.35,
  source: "https://blinkvm.dev/benchmarks/",
  summary:
    "blink-4vcpu ($0.004/min) ran three public CI builds (spotify-player, opencode, PostHog; cold, medians of 5 runs) in 8m 09s against 19m 11s on GitHub's 4 vCPU runner ($0.012/min list price), 2.35x as fast, measured 2026-12-17. Same-size 2 vCPU (blink, $0.002/min) is 67% cheaper per minute than GitHub-hosted 2-core ($0.006/min). CI jobs bill per second with a 60-second minimum per job. Method and every job: https://blinkvm.dev/benchmarks/. Actual speedup varies by workload.",
} as const;

/**
 * Speedup the blink-4vcpu upgrade estimate assumes over GitHub's 2-core runner when the caller passes none: equal
 * minutes. No current benchmark measures that pair, so a speedup has to come from the user's own jobs.
 */
export const DEFAULT_UPGRADE_SPEEDUP = 1;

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
