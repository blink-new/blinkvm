# Docker Buildx with layer cache on BlinkVM

A tiny Python HTTP server image: built and smoke-tested on every push, then built for linux/amd64 and linux/arm64 and pushed to GitHub Container Registry on `main`, with the GitHub Actions layer cache. CI runs on a BlinkVM `blink` runner (2 vCPU, $0.002/min) through [.github/workflows/ci.yml](.github/workflows/ci.yml).

Guide: https://blinkvm.dev/guides/docker-buildx-layer-cache/

## Use it in your repository

1. Install the BlinkVM GitHub App on the repository (or let your coding agent do it: `curl -fsSL https://blinkvm.dev/install.sh | sh`, then `blinkvm-agent audit`).
2. Change `runs-on: ubuntu-latest` to `runs-on: blink` in your workflow. Nothing else changes: the image is Ubuntu 26.04 with the same toolset as `ubuntu-latest`, and `actions/cache` works as usual.
3. Push and confirm the run is green.

To use this folder as a starting point, copy it to the root of a new repository; GitHub only runs workflows from the root `.github/workflows/` directory.

## Run locally

```sh
docker build -t example .
docker run --rm -p 8080:8080 example
```

## Pick a size

- `blink` (2 vCPU, $0.002/min) is 67% cheaper per minute than GitHub-hosted 2-core `ubuntu-latest` ($0.006/min).
- Use `blink-4vcpu` or larger for multi-platform builds: the arm64 half runs under QEMU.
- `blink-4vcpu` ($0.004/min) ran three public CI builds (spotify-player, opencode, PostHog; cold, medians of 5 runs) in 8m 09s against 19m 11s on GitHub's 4 vCPU runner, 2.35x as fast (measured 2026-12-17). Method and every job: https://blinkvm.dev/benchmarks/.

Live sizes: Linux x64 and arm64, 2 to 16 vCPU. Windows, GPU, and 32 or 64 vCPU are not yet enabled; macOS is waitlist only.
