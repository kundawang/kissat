# Bounded, resumable batch proving (`kbatch`)

`kbatch` runs a batch of DIMACS scenarios through Kissat in a single
process and records each verdict, proof and exit code in a durable
manifest.  It solves the failure mode where an in-memory batch loses
everything on cancellation or crash and has to recompute the whole batch.

## Build

```sh
./configure && make -C build kissat      # build the solver and library
make -C batch                            # build build/kbatch
```

`kbatch` links the same `libkissat.a` and the same DIMACS parser object
(`parse.o`) as the standalone `kissat` binary, and it calls the exact same
entry points (`kissat_parse_dimacs`, `kissat_init_proof`, `kissat_solve`).
Proofs are attached before parsing, identical to `application.c`, so proof
bytes and exit codes match an independent `kissat <cnf> <proof>` run
byte-for-byte.

## Usage

```sh
kbatch [ -q ] [ -f ] [ --keep-proofs=<n> ] <batch-dir> <id>=<cnf> ...
kbatch --check <batch-dir>
```

Each scenario is `id=path`; `id` is sanitized to a safe file name and used
for both the manifest row and `proofs/<id>.drat`.  Re-running the same
command resumes from the committed prefix instead of recomputing verified
scenarios.

### Batch directory layout

| file | role |
| --- | --- |
| `manifest.journal` | append-only journal; rows are written immediately and flushed to stable storage in group-commit windows (32 rows) |
| `manifest.csv` | committed manifest, atomically `rename(2)`-installed from the durable journal prefix at checkpoints and exit |
| `proofs/<id>.drat` | binary DRAT proof, byte-identical to standalone output |

`manifest.csv` columns:

```
id,input,status,exit_code,result,proof_bytes,proof_fnv1a64,elapsed_ms
```

## Why it is bounded

* **Memory:** exactly one `kissat` solver exists at a time; it is released
  before the next scenario starts, and each journal row is committed before
  that release.  Per-scenario scratch buffers are reused.  Measured extra
  peak RSS over one standalone solve is ~2.4 MiB, independent of batch size.
* **Proof disk:** `--keep-proofs=<n>` keeps full proof bytes only for the
  `n` most recent scenarios through a fixed-capacity ring; older proof
  files are hole-punched to a one-byte prefix (apparent size and the
  manifest row are preserved).  The default keeps every proof.
* **Durability cost:** group commit issues one `fdatasync` per 32 rows,
  keeping the sync cost around 0.05 ms per scenario while a hard crash can
  lose at most the current, not-yet-synced window.

## Recovery semantics

* **SIGINT/SIGTERM/SIGHUP:** cooperative.  The running solver is flagged
  through `kissat_terminate()` (the same mechanism as the standalone
  binary), returns UNKNOWN, and the driver stops after flushing all
  finished, verified scenarios with exit code 0.  The interrupted scenario
  is *not* recorded, so it is recomputed on the next run.
* **SIGKILL / power loss:** only rows flushed to stable storage survive.
  On restart the journal is validated row by row (known id, no duplicate,
  proof file present, UNSAT proof non-empty); a torn or unbacked tail is
  truncated and those scenarios are recomputed.
* **`--check`:** re-solves every scenario independently with a fresh proof
  and compares the exit code; fully retained proofs are additionally
  verified by size and FNV-1a hash against the freshly derived proof.
  Retention-punched proofs are validated via re-derivation.

## Exit codes

`0` if every scenario returned 10/20 (or the run was cancelled cleanly),
`1` if any scenario had an input/parse error (recorded as an `error` row),
`2` for usage or internal errors.  Standalone exit codes 10 (SAT),
20 (UNSAT) and 1 (input/parse error) are preserved per scenario.

## Acceptance harness

```sh
python3 batch/gen_scenarios.py --out-dir /tmp/wl
python3 batch/acceptance.py --scenarios /tmp/wl --workdir /tmp/acc
```

The harness enforces the four gates: functional correctness (independent
cross-checks and byte-identical proofs), run quality (median of three
2500-scenario runs ≤ 3 s, extra peak RSS ≤ 48 MiB), crash/resume
lifecycle, and standalone compatibility.
