import {
  BENCHMARK,
  BLINK_PER_MINUTE_USD,
  DEFAULT_UPGRADE_SPEEDUP,
  FREE_CREDIT_USD,
  GITHUB_PER_MINUTE_USD,
  parseBucket,
  RUNNER_LABELS,
} from "./prices.js";

export interface EstimateInput {
  /** Monthly GitHub-hosted minutes keyed by bucket, e.g. { "linux-x64-2": 10000 }. */
  minutes: Record<string, number>;
  /** Optional loaded engineer cost per hour, to value CI hours saved by the 4 vCPU upgrade. */
  hourlyEngUsd?: number | null;
  /** Wall-time speedup to assume for the 4 vCPU upgrade, measured on the user's own jobs. Defaults to 1 (equal minutes). */
  speedupFactor?: number;
}

export interface BucketEstimate {
  bucket: string;
  blinkLabel: string;
  monthlyMinutes: number;
  githubPerMinuteUsd: number;
  blinkPerMinuteUsd: number;
  githubMonthlyUsd: number;
  blinkMonthlyUsd: number;
  monthlySavingsUsd: number;
  savingsPercent: number;
}

export interface Estimate {
  totalMonthlyMinutes: number;
  ignoredBuckets: string[];
  buckets: BucketEstimate[];
  /** Same-size runners at equal raw minutes (no speedup assumed). The conservative number. */
  sameSizeEqualMinutes: {
    githubMonthlyUsd: number;
    blinkMonthlyUsd: number;
    monthlySavingsUsd: number;
    annualSavingsUsd: number;
    savingsPercent: number;
  };
  /** Moving GitHub 2-core Linux x64 minutes to blink-4vcpu, at equal minutes unless a speedup is passed. */
  upgradeTo4vcpu: {
    applicable: boolean;
    baselineMonthlyMinutes: number;
    speedupFactor: number;
    githubMonthlyUsd: number;
    blink4vcpuMonthlyUsd: number;
    monthlySavingsUsd: number;
    annualSavingsUsd: number;
    savingsPercent: number;
    ciHoursSavedPerMonth: number;
    estimatedEngValueMonthlyUsd: number | null;
  };
  freeCredit: { creditUsd: number; linux2vcpuMinutes: number; linux4vcpuMinutes: number };
  evidence: string;
}

export function round(n: number, digits = 2): number {
  const f = 10 ** digits;
  return Math.round(n * f) / f;
}

/**
 * Same formulas as `blinkvm-agent audit`: same-size savings at 1.0x equal minutes first, then a separate
 * blink-4vcpu vs GitHub 2-core comparison that divides minutes by the caller's speedup (1.0x by default).
 */
export function estimateSavings(input: EstimateInput): Estimate {
  const speedupFactor =
    typeof input.speedupFactor === "number" && Number.isFinite(input.speedupFactor) && input.speedupFactor > 0
      ? input.speedupFactor
      : DEFAULT_UPGRADE_SPEEDUP;
  const buckets: BucketEstimate[] = [];
  const ignoredBuckets: string[] = [];
  let total = 0;
  let gh = 0;
  let blink = 0;
  let linux2 = 0;

  for (const [key, raw] of Object.entries(input.minutes ?? {})) {
    const minutes = Number(raw);
    if (!Number.isFinite(minutes) || minutes <= 0) continue;
    const parsed = parseBucket(key);
    if (!parsed) {
      ignoredBuckets.push(key);
      continue;
    }
    const { platform, vcpus } = parsed;
    const ghRate = GITHUB_PER_MINUTE_USD[platform][vcpus];
    const blinkRate = BLINK_PER_MINUTE_USD[platform][vcpus];
    const ghCost = minutes * ghRate;
    const blinkCost = minutes * blinkRate;
    total += minutes;
    gh += ghCost;
    blink += blinkCost;
    if (key === "linux-x64-2") linux2 += minutes;
    buckets.push({
      bucket: key,
      blinkLabel: RUNNER_LABELS[platform][vcpus],
      monthlyMinutes: round(minutes, 1),
      githubPerMinuteUsd: ghRate,
      blinkPerMinuteUsd: blinkRate,
      githubMonthlyUsd: round(ghCost),
      blinkMonthlyUsd: round(blinkCost),
      monthlySavingsUsd: round(ghCost - blinkCost),
      savingsPercent: round(ghCost > 0 ? ((ghCost - blinkCost) / ghCost) * 100 : 0, 1),
    });
  }

  const savings = gh - blink;
  const applicable = linux2 > 0;
  const upGh = linux2 * GITHUB_PER_MINUTE_USD["linux-x64"][2];
  const fasterMinutes = applicable ? linux2 / speedupFactor : 0;
  const upBlink = fasterMinutes * BLINK_PER_MINUTE_USD["linux-x64"][4];
  const upSavings = upGh - upBlink;
  const hoursSaved = (linux2 - fasterMinutes) / 60;
  const eng =
    typeof input.hourlyEngUsd === "number" && Number.isFinite(input.hourlyEngUsd) && input.hourlyEngUsd > 0
      ? input.hourlyEngUsd
      : null;

  return {
    totalMonthlyMinutes: round(total, 1),
    ignoredBuckets,
    buckets,
    sameSizeEqualMinutes: {
      githubMonthlyUsd: round(gh),
      blinkMonthlyUsd: round(blink),
      monthlySavingsUsd: round(savings),
      annualSavingsUsd: round(savings * 12),
      savingsPercent: round(gh > 0 ? (savings / gh) * 100 : 0, 1),
    },
    upgradeTo4vcpu: {
      applicable,
      baselineMonthlyMinutes: round(linux2, 1),
      speedupFactor,
      githubMonthlyUsd: round(upGh),
      blink4vcpuMonthlyUsd: round(upBlink),
      monthlySavingsUsd: round(upSavings),
      annualSavingsUsd: round(upSavings * 12),
      savingsPercent: round(upGh > 0 ? (upSavings / upGh) * 100 : 0, 1),
      ciHoursSavedPerMonth: round(hoursSaved, 1),
      estimatedEngValueMonthlyUsd: eng && applicable ? round(hoursSaved * eng) : null,
    },
    freeCredit: {
      creditUsd: FREE_CREDIT_USD,
      linux2vcpuMinutes: Math.round(FREE_CREDIT_USD / BLINK_PER_MINUTE_USD["linux-x64"][2]),
      linux4vcpuMinutes: Math.round(FREE_CREDIT_USD / BLINK_PER_MINUTE_USD["linux-x64"][4]),
    },
    evidence: BENCHMARK.summary,
  };
}
