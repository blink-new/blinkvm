# BlinkVM speed race: data and method

> **Superseded.** This is the 2026-12-10 race, kept as a dated record. Quote the current benchmark, measured 2026-12-17, instead: https://blinkvm.dev/benchmarks/.

On 2026-12-10, 21 open-source projects at pinned upstream commits ran their own CI workflows twice: once on BlinkVM `blink-4vcpu` (4 vCPU, $0.004/min) and once on GitHub-hosted 2-core `ubuntu-latest` (2 vCPU, $0.006/min). 120 Linux jobs ran on each side.

**`blink-4vcpu` finished 1.63x faster in aggregate wall time at 68.9% lower cost.**

| Measure | `blink-4vcpu` | GitHub-hosted 2-core | Result |
| --- | ---: | ---: | --- |
| Aggregate wall time, start-up included | 3,278 s (54.6 min) | 5,352 s (89.2 min) | 1.63x faster |
| Median per-project wall-time speedup | | | 1.51x (geometric mean 1.45x) |
| Total job execution time, start-up excluded | 9,395 s | 16,398 s | 1.75x faster |
| Projects faster on wall time | 18 of 21 | | 21 of 21 faster on execution time |
| Start-up wait, median (p95, max) | 21 s (32 s, 39 s) | 2 s (3 s, 7 s) | GitHub starts faster |
| Billed cost, all 120 jobs | $0.63 | $2.02 | 68.9% lower |
| Workflow results matching | | | 21 of 21 |

BlinkVM jobs start slower: 21 s median versus 2 s, because every BlinkVM job in this race booted a fresh machine with no warm pool. Wall time above includes that wait.

Same-size comparison: BlinkVM 2 vCPU (`blink`, $0.002/min) is 67% cheaper per minute than GitHub-hosted 2-core ($0.006/min). The race measured the 4 vCPU size only.

## Files

- [data.json](data.json): full data set, including runner specs, totals, and per-project notes.
- [data.csv](data.csv): one row per project.

Columns: `blinkWallSeconds` and `githubWallSeconds` are wall time from workflow creation to the end of the last executed Linux job. `*RunSeconds` is the sum of job execution time. `*QueueMedianSeconds` is the median wait from job creation to job start. `*CostUsd` is billed cost under each side's billing rule. `wallSpeedup` and `runSpeedup` are GitHub seconds divided by BlinkVM seconds.

## Per-project results

| Project at pinned commit | Commit | Kind | Jobs | Result | BlinkVM wall | GitHub wall | Speedup | BlinkVM cost | GitHub cost |
| --- | --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| [vuejs/core](https://github.com/vuejs/core/tree/5cef53d1a8de26cde91e4d2ee0ac26104875679e) | `5cef53d1a8de` | pnpm monorepo with browser e2e | 3 | pass | 112 s | 121 s | 1.08x | $0.0119 | $0.0360 |
| [excalidraw/excalidraw](https://github.com/excalidraw/excalidraw/tree/c22fb7990998bc16cc5643b5e91f071032e25fb2) | `c22fb7990998` | React app, Yarn, Vitest | 1 | pass | 235 s | 606 s | 2.58x | $0.0139 | $0.0660 |
| [pallets/flask](https://github.com/pallets/flask/tree/49943b5a94413a530761350f04e896f76e8d620e) | `49943b5a9441` | Python library, uv and tox | 10 | pass | 49 s | 50 s | 1.02x | $0.0107 | $0.0600 |
| [psf/black](https://github.com/psf/black/tree/1ffeb279aa37a737e8dd976e1b7f9b09f144821c) | `1ffeb279aa37` | Python tool | 7 | pass | 110 s | 185 s | 1.68x | $0.0315 | $0.1020 |
| [encode/httpx](https://github.com/encode/httpx/tree/e347fb5e93b91f7cf63a575f595f33db8d90fe20) | `e347fb5e93b9` | Python library | 5 | pass | 67 s | 65 s | 0.97x | $0.0139 | $0.0300 |
| [django/django](https://github.com/django/django/tree/2f9b2a6bb04f93e9226d9ebed80da19745049551) | `2f9b2a6bb04f` | Python web framework with databases | 3 | pass | 254 s | 626 s | 2.46x | $0.0181 | $0.0780 |
| [huggingface/huggingface_hub](https://github.com/huggingface/huggingface_hub/tree/560855f40fe1b0106ce3e6034d632a255d44da63) | `560855f40fe1` | Python ML library | 12 | pass | 155 s | 148 s | 0.95x | $0.0523 | $0.1500 |
| [spf13/cobra](https://github.com/spf13/cobra/tree/adbc8813901bba65827259daa8e22ff94ec1f30e) | `adbc8813901b` | Go library | 10 | pass | 42 s | 49 s | 1.17x | $0.0084 | $0.0600 |
| [caddyserver/caddy](https://github.com/caddyserver/caddy/tree/23ef0d17ecbf79da414e48e2918886d4d1356d34) | `23ef0d17ecbf` | Go server | 1 | pass | 232 s | 458 s | 1.97x | $0.0143 | $0.0480 |
| [labstack/echo](https://github.com/labstack/echo/tree/59aacddc4a13904b8a80a76f1ec838c495b5feca) | `59aacddc4a13` | Go web framework | 3 | pass | 58 s | 86 s | 1.48x | $0.0075 | $0.0300 |
| [traefik/whoami](https://github.com/traefik/whoami/tree/1ce75d01b6978863647da42557a707a479da3a51) | `1ce75d01b697` | Go service with Docker | 1 | same failure on both | 84 s | 64 s | 0.76x | $0.0032 | $0.0120 |
| [BurntSushi/ripgrep](https://github.com/BurntSushi/ripgrep/tree/3e85c6c148fdce38a99ceeb9d2780dc7b03b4a4f) | `3e85c6c148fd` | Rust CLI, cross-compiling | 19 | pass | 355 s | 363 s | 1.02x | $0.1499 | $0.3720 |
| [spring-projects/spring-petclinic](https://github.com/spring-projects/spring-petclinic/tree/1a87d2987d2cb7bd4247859db286b068cad1c40c) | `1a87d2987d2c` | Java, Maven and Gradle | 2 | pass | 150 s | 233 s | 1.55x | $0.0139 | $0.0420 |
| [google/gson](https://github.com/google/gson/tree/e5ab9264f801b68c775091be52fe76fd5b5f7511) | `e5ab9264f801` | Java library, Maven | 9 | pass | 129 s | 275 s | 2.13x | $0.0427 | $0.1620 |
| [apache/commons-lang](https://github.com/apache/commons-lang/tree/13c0db5420d65ada9d4aa692cc25283b97e36467) | `13c0db5420d6` | Java library, long Maven build | 7 | pass | 244 s | 462 s | 1.89x | $0.0919 | $0.2580 |
| [FluentValidation/FluentValidation](https://github.com/FluentValidation/FluentValidation/tree/5903fa65863ec66dabf10646b9c09b33130a03e8) | `5903fa65863e` | .NET library | 1 | pass | 69 s | 125 s | 1.81x | $0.0033 | $0.0180 |
| [ardalis/CleanArchitecture](https://github.com/ardalis/CleanArchitecture/tree/6266ebcf62cb209795d39dd3101d5dd0d3c686ff) | `6266ebcf62cb` | .NET solution template | 2 | pass | 113 s | 152 s | 1.35x | $0.0104 | $0.0300 |
| [dotnet/eShop](https://github.com/dotnet/eShop/tree/f75cb1d7f56b6a65dbe0eb578a3e8317a542d6bd) | `f75cb1d7f56b` | .NET services with Playwright | 2 | pass | 128 s | 215 s | 1.68x | $0.0123 | $0.0480 |
| [jekyll/jekyll](https://github.com/jekyll/jekyll/tree/78aac81e69c2ac651d1d1936572557759f1b51f6) | `78aac81e69c2` | Ruby | 5 | same failure on both | 217 s | 262 s | 1.21x | $0.0177 | $0.0540 |
| [phoenixframework/phoenix](https://github.com/phoenixframework/phoenix/tree/bbbf31dda6cfb08c8e776d1e99a3985d891c7e20) | `bbbf31dda6cf` | Elixir with Postgres | 16 | workflow failed on both, different matrix leg | 219 s | 420 s | 1.92x | $0.0829 | $0.3180 |
| [android/compose-samples](https://github.com/android/compose-samples/tree/924e1b5587f54f1a8b48c39aee0f30c2f503f97d) | `924e1b5587f5` | Android, Gradle | 1 | pass | 256 s | 387 s | 1.51x | $0.0157 | $0.0420 |
| **Total, 21 projects** | | | **120** | **21 of 21 match** | **3,278 s** | **5,352 s** | **1.63x** | **$0.63** | **$2.02** |

Notes on individual projects (failures, mapping choices, and image differences) are in the `note` field of [data.json](data.json).

## Method

1. **Same code on both sides.** Each project was copied at the pinned upstream commit above into a private test repository, on two branches. Workflow files were identical except for `runs-on:`.
2. **Runner mapping.** Every Linux `runs-on:` target became `blink-4vcpu` on the BlinkVM branch and stayed GitHub's 2-core hosted label on the GitHub branch: `ubuntu-latest` for 20 projects (104 jobs) and `ubuntu-24.04` for `phoenixframework/phoenix` (16 jobs), which pins that label upstream. `huggingface/huggingface_hub` targets a custom runner group upstream; it was mapped to `blink-4vcpu` and `ubuntu-latest`. Non-Linux matrix legs were removed on both branches.
3. **BlinkVM side.** Cold per-job EC2 machines (Spot with On-Demand fallback, instance types `m8i.xlarge`, `m8i-flex.xlarge`, `r8i.xlarge`), no warm pool, region `us-east-2`, Ubuntu 26.04 image built 2026-12-08, `/dev/kvm` exposed.
4. **GitHub side.** GitHub-hosted runners on a private repository: image ubuntu-26.04 version 20261129.15.1 for `ubuntu-latest`, and ubuntu-24.04 version 20261129.29.1 for `phoenixframework/phoenix`. Jobs were paced below the 20-job concurrency limit for personal private repositories; the longest queue wait observed was 7 s.
5. **Wall time** runs from workflow creation to the end of the last executed Linux job, excluding skipped conditional jobs, so both sides execute the same job set per project.
6. **Cost** uses each provider's billing rule on 2026-12-10: BlinkVM billed per second of job execution with no minimum then (CI jobs bill a 60-second minimum per job since 2026-12-19) ($0.004/min = $0.6263 for 9,395 s). GitHub rounds each job up to a whole minute ($0.006/min x 336 rounded-up job minutes = $2.016).
7. **Result parity.** 18 projects passed on both sides; `traefik/whoami` and `jekyll/jekyll` failed on the same jobs on both sides (upstream issues); `phoenixframework/phoenix` failed on both sides on a different matrix leg because the images differ (Ubuntu 26.04 versus 24.04).

### Limits of this data

- One run per side per project. CI times vary run to run; rerun on your own code before relying on a number.
- The comparison is 4 vCPU against 2 vCPU on purpose: it compares BlinkVM's recommended size with GitHub's default runner. Same-size price comparisons are in the pricing table at https://blinkvm.dev.
- Short jobs gain less: BlinkVM's 21 s median start-up wait is a bigger share of a 50 s workflow (for example `pallets/flask`, 1.02x) than of a 10 minute one (`excalidraw/excalidraw`, 2.58x).

## Reproduce on your own repository

The reusable workflow [`.github/workflows/bench.yml`](../.github/workflows/bench.yml) runs the same commands on `blink-4vcpu` and `ubuntu-latest` side by side and writes the comparison (queue, run, wall time, cost under each billing rule) to the run summary.

1. Install the BlinkVM GitHub App on the repository and add credit (new accounts get a one-time $10 trial credit):

   ```sh
   curl -fsSL https://blinkvm.dev/install.sh | sh
   blinkvm-agent signup --email you@example.com
   blinkvm-agent verify --email you@example.com --challenge-id <id> --code <6-digit code>
   blinkvm-agent status --wait
   ```

2. Add `.github/workflows/blinkvm-bench.yml` to your repository with your own build and test commands:

   ```yaml
   name: BlinkVM bench
   on: workflow_dispatch
   jobs:
     bench:
       uses: blink-new/blinkvm/.github/workflows/bench.yml@main
       permissions:
         contents: read
         actions: read
       with:
         run: |
           npm ci
           npm test
   ```

3. Run it 3 or more times (`gh workflow run blinkvm-bench.yml`) and compare the medians in each run's summary.

Optional inputs: `blink-label` (default `blink-4vcpu`), `baseline-label` (default `ubuntu-latest`), `blink-price-per-minute` (default `0.004`), `baseline-price-per-minute` (default `0.006`; use `0` for public repositories, where GitHub-hosted standard runners are free), `working-directory`, and `timeout-minutes`.

To race a whole existing workflow instead of a command list, copy it to a second file, change every `runs-on: ubuntu-latest` to `runs-on: blink-4vcpu`, trigger both on the same commit, and compare run durations with `gh run view <run-id> --json jobs`.

## License

MIT, like the rest of this repository. Operated by 1Flow, Inc.
