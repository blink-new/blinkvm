# Race BlinkVM sandboxes on your own key

`race.py` times the same workload on BlinkVM sandboxes from your machine: create a sandbox, run a command, write and read
a 1 KiB file, pause, resume (and check the file is still there), and delete. It talks to BlinkVM's HTTP API with
Python's standard library only, so there is nothing to install.

```sh
BLINKVM_API_KEY=odr_sk_... uv run https://raw.githubusercontent.com/blink-new/blinkvm/main/race/race.py
# or, from a checkout:
BLINKVM_API_KEY=odr_sk_... python3 race/race.py --runs 20 --parallel 2
```

It prints p50 and p95 for each step (nearest rank, so each is a time that was measured), counts every failed step with
its error, and gives the running time of the run's sandboxes at BlinkVM's list price. A paused sandbox pays no CPU or
memory.

- `--runs N`: sandboxes to time (default 20). `--parallel N`: how many at once (default 1).
- `--template NAME`: start from one of your templates instead of the account's default.
- `--json FILE`: also write every sample and error to a file.
- `--price vcpu_s=...` or `--price gib_s=...`: use another list price.

Every sandbox the script creates carries the label `blinkvm-race=<run id>` and is deleted by its ID when its run ends,
also after an error or Ctrl-C (a second Ctrl-C quits at once). At the end it also deletes any sandbox that carries the
run's own label, so a create whose answer never arrived is not left running; it never touches other sandboxes.
