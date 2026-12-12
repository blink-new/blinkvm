# Sandbox race: BlinkVM against E2B and Daytona, on your own keys

One command races the same sandbox workload on BlinkVM and your current provider and prints a table you can share. Every number is measured live from your machine when you run it. Nothing is precomputed.

```sh
export BLINKVM_API_KEY=odr_sk_...     # https://blinkvm.dev/docs/api-keys/
export E2B_API_KEY=e2b_...            # your E2B key
export DAYTONA_API_KEY=dtn_...        # optional: adds a Daytona column
uv run https://raw.githubusercontent.com/blink-new/blinkvm/main/race/race.py
```

It needs [uv](https://docs.astral.sh/uv/getting-started/installation/), which installs Python and the SDKs for this one run. `pipx run <same URL>` works too.

## What it does

For each provider, it runs this sequence 20 times (`-n` changes the count), with the providers side by side:

1. **create** a sandbox: BlinkVM and E2B from the `base` template (`--template` picks another), Daytona from its default snapshot (`--daytona-snapshot` picks another),
2. run a **command** (`echo hello`, and it checks the output),
3. **write** a 1 KiB file, then **read** it back and compare,
4. **pause** the sandbox and **resume** it, then check that the file survived,
5. **kill** it.

BlinkVM and E2B both run through the official `e2b` Python SDK. BlinkVM differs only in its domain (`blinkvm.dev`) and key, so the BlinkVM column is exactly the code you would run after switching. Daytona runs through its own official SDK.

The table shows the p50 and p95 of each step over the runs that succeeded, plus a count of failures. Errors are listed under the table, never dropped. It also shows each provider's sandbox size and list price per hour at that size, the cost of this run's running time, and every provider's list price at the same 2 vCPU / 2 GiB size. That last row exists because each provider's `base` default is a different size.

## Cleanup

Every sandbox carries the metadata `blinkvm-race=<run id>`. Each one is killed by its ID when its run ends. At the end, the script lists anything still tagged with this run and kills it too. That also happens on Ctrl-C (press it twice to stop at once), on `kill`, or when the terminal closes. Daytona sandboxes are created to stop after 15 idle minutes and delete themselves an hour later, so even a `kill -9` keeps nothing for good. If something can't be killed, the script prints its ID and exits with status 1.

## Options

| Flag | Default | Meaning |
| --- | --- | --- |
| `-n`, `--runs` | 20 | Runs per provider |
| `--providers` | each one whose key is set | A comma list of `blinkvm`, `e2b` and `daytona` |
| `--template` | `base` | The template BlinkVM and E2B start from |
| `--daytona-snapshot` | Daytona's default | The snapshot Daytona starts from |
| `--price e2b.vcpu_s=0.000014` | the list prices in `race.py` | Overrides a price per vCPU-second (`vcpu_s`) or per GiB-second (`gib_s`) |
| `--json out.json` | none | Also writes every sample and error to a file |
| `--sequential` | off | Runs the providers one after another instead of side by side |

## Fine print

- **Unset `E2B_DOMAIN` first.** If your shell sets it (for example, because you already switched to BlinkVM), the script stops with status 2. Otherwise the E2B column could silently talk to BlinkVM.
- **Location affects latency.** Times include the network between your machine and each provider. Run the script from where your agents run.
- **Daytona's pause.** The script tries Daytona's memory pause first. Where Daytona refuses it, the script stops and starts the sandbox instead (disk kept, memory lost) and doesn't try pause again. The report names which kind ran.
- **What the cost leaves out.** It is per second of running time at public list prices. Plan fees, free credits, storage and egress are left out. The prices and their source pages are at the top of `race.py`.
- **Keys.** They are read from the environment, sent only to their own provider, and scrubbed from every message the script prints.
