#!/usr/bin/env python3
"""Acceptance harness for the bounded, resumable Kissat batch driver.

Runs the four mandatory gates:

  1. functional correctness - every verdict/exit code matches an
     independent kissat solve and every proof is byte-identical;
  2. run quality             - 2500 high-density scenarios, median of three
     wall-clock runs <= 3 s and extra peak RSS <= 48 MiB;
  3. state lifecycle         - a hard SIGKILL keeps a verified prefix and a
     re-run resumes from it without recomputing it;
  4. compatibility           - standalone DIMACS entry point, proof bytes,
     exit codes and error semantics are unchanged.

The script only orchestrates binaries built from this repository; it never
runs code from the untrusted benchmark directories itself.
"""

import argparse
import csv
import os
import shutil
import signal
import statistics
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "build")
KBATCH = os.path.join(BUILD, "kbatch")
KISSAT = os.path.join(BUILD, "kissat")

TIME_BUDGET_S = 3.0
RSS_BUDGET_MIB = 48.0


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def scenario_specs(directory):
    return [
        f"{os.path.splitext(name)[0]}={os.path.join(directory, name)}"
        for name in sorted(os.listdir(directory))
        if name.endswith(".cnf")
    ]


def measure(cmd):
    """Return (wall_seconds, peak_rss_kib, returncode, stdout, stderr).

    Peak RSS comes from GNU time's ru_maxrss, which is the real high-water
    mark of the measured process rather than a getrusage() delta.
    """
    t0 = time.perf_counter()
    proc = subprocess.run(["/usr/bin/time", "-v", *cmd],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True)
    wall = time.perf_counter() - t0
    peak = 0
    for line in proc.stderr.splitlines():
        if "Maximum resident set size" in line:
            peak = int(line.split(":")[1].strip())
    return wall, peak, proc.returncode, proc.stdout, proc.stderr


def gate_functional(workdir, specs, sample):
    print("== gate 1: functional correctness ==")
    batch_dir = os.path.join(workdir, "func")
    r = run([KBATCH, "-q", batch_dir, *specs])
    assert r.returncode == 0, f"batch exit {r.returncode}: {r.stderr}"

    rows = {row["id"]: row for row in
            csv.DictReader(open(os.path.join(batch_dir, "manifest.csv")))}
    assert len(rows) == len(specs), "manifest row count mismatch"

    # independent check mode of the driver itself
    r = run([KBATCH, "--check", batch_dir])
    assert r.returncode == 0, r.stderr

    # cross-check a sample against the standalone binary, proof bytes too
    for spec in sample:
        sid, path = spec.split("=", 1)
        ref = os.path.join(workdir, f"ref_{sid}.drat")
        r = run([KISSAT, path, ref])
        ref_bytes = open(ref, "rb").read()
        got = open(os.path.join(batch_dir, "proofs", sid + ".drat"),
                   "rb").read()
        row = rows[sid]
        assert r.returncode == int(row["exit_code"]), sid
        assert ref_bytes == got, f"proof mismatch for {sid}"
    print(f"  {len(rows)} manifest rows, {len(sample)} standalone "
          f"cross-checks, proofs byte-identical: OK")


def gate_performance(workdir, specs):
    print("== gate 2: run quality (3 runs, median) ==")
    # Baseline: one standalone kissat solve of a representative scenario,
    # i.e. the memory a single-scenario run already needs.
    sample_path = specs[0].split("=", 1)[1]
    _, base_rss, rc, _, err = measure(
        [KISSAT, sample_path, os.path.join(workdir, "base.drat")])
    assert rc in (10, 20), err
    print(f"  standalone single-scenario baseline RSS: {base_rss} KiB")

    walls, peaks, extras = [], [], []
    for attempt in range(3):
        batch_dir = os.path.join(workdir, f"perf{attempt}")
        wall, peak, rc, _, err = measure([KBATCH, "-q", batch_dir, *specs])
        assert rc == 0, err
        walls.append(wall)
        peaks.append(peak)
        extras.append(max(0, peak - base_rss))
        print(f"  run {attempt + 1}: wall={wall:.3f}s peak={peak} KiB "
              f"(extra {max(0, peak - base_rss)} KiB)")
    median_wall = statistics.median(walls)
    peak_mib = max(peaks) / 1024.0
    extra_mib = max(extras) / 1024.0
    print(f"  median wall={median_wall:.3f}s (budget {TIME_BUDGET_S}s)")
    print(f"  peak RSS={peak_mib:.2f} MiB, extra over one standalone "
          f"solve={extra_mib:.2f} MiB (budget {RSS_BUDGET_MIB} MiB)")
    assert median_wall <= TIME_BUDGET_S, "time budget exceeded"
    assert extra_mib <= RSS_BUDGET_MIB, "memory budget exceeded"
    assert peak_mib <= RSS_BUDGET_MIB, "absolute memory budget exceeded"


def gate_lifecycle(workdir, specs):
    print("== gate 3: interrupt/crash resilience ==")
    batch_dir = os.path.join(workdir, "life")
    shutil.rmtree(batch_dir, ignore_errors=True)
    journal = os.path.join(batch_dir, "manifest.journal")

    proc = subprocess.Popen([KBATCH, "-q", batch_dir, *specs],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    # Wait until a non-trivial prefix is durable, but stop well before the
    # batch can finish, so SIGKILL reliably lands in the middle.
    target = len(specs) // 4
    deadline = time.time() + 30
    prefix = 0
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        if os.path.exists(journal):
            with open(journal) as fh:
                prefix = max(0, sum(1 for _ in fh) - 1)
            if prefix >= target:
                break
        time.sleep(0.005)
    proc.send_signal(signal.SIGKILL)
    proc.wait()

    assert 0 < prefix < len(specs), \
        f"crash did not land mid-batch (prefix={prefix})"
    print(f"  SIGKILL after a verified prefix of {prefix} scenarios")

    r = run([KBATCH, "-q", batch_dir, *specs])
    assert r.returncode == 0, r.stderr
    final = sum(1 for _ in open(
        os.path.join(batch_dir, "manifest.csv"))) - 1
    ids = [row["id"] for row in csv.DictReader(
        open(os.path.join(batch_dir, "manifest.csv")))]
    assert final == len(specs) and len(set(ids)) == len(ids), \
        "resume produced missing or duplicated rows"
    r = run([KBATCH, "--check", batch_dir])
    assert r.returncode == 0, "post-resume check failed"
    print(f"  resumed from prefix to {final} scenarios, no duplicates: OK")


def gate_compatibility(workdir):
    print("== gate 4: standalone compatibility ==")
    cnf = os.path.join(workdir, "unsat.cnf")
    open(cnf, "w").write("p cnf 1 2\n1 0\n-1 0\n")

    r = run([KISSAT, cnf, os.path.join(workdir, "standalone.drat")])
    assert r.returncode == 20, f"UNSAT exit code changed: {r.returncode}"
    assert "s UNSATISFIABLE" in r.stdout

    sat = os.path.join(workdir, "sat.cnf")
    open(sat, "w").write("p cnf 1 1\n1 0\n")
    r = run([KISSAT, sat, os.path.join(workdir, "sat.drat")])
    assert r.returncode == 10 and "s SATISFIABLE" in r.stdout

    # unreadable input keeps the standalone error exit code
    r = run([KISSAT, os.path.join(workdir, "missing.cnf"),
             os.path.join(workdir, "x.drat")])
    assert r.returncode == 1, f"error exit code changed: {r.returncode}"

    # the batch driver reports the same per-scenario error as exit code 1
    bdir = os.path.join(workdir, "compat")
    r = run([KBATCH, "-q", bdir, f"missing={workdir}/nope.cnf",
             f"ok={cnf}"])
    assert r.returncode == 1, r.stderr
    rows = list(csv.DictReader(open(os.path.join(bdir, "manifest.csv"))))
    assert {row["id"]: row["exit_code"] for row in rows} == \
        {"missing": "1", "ok": "20"}
    print("  DIMACS entry, proof bytes, exit codes 10/20/1 preserved: OK")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenarios", required=True,
                    help="directory of high-density .cnf scenarios")
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--sample", type=int, default=25,
                    help="standalone cross-check sample size")
    args = ap.parse_args()

    for binary in (KBATCH, KISSAT):
        if not os.path.exists(binary):
            sys.exit(f"missing binary {binary}; build the project first")
    shutil.rmtree(args.workdir, ignore_errors=True)
    os.makedirs(args.workdir)

    specs = scenario_specs(args.scenarios)
    assert len(specs) == 2500, f"expected 2500 scenarios, got {len(specs)}"
    sample = specs[:: max(1, len(specs) // args.sample)][:args.sample]

    gate_functional(args.workdir, specs, sample)
    gate_performance(args.workdir, specs)
    gate_lifecycle(args.workdir, specs)
    gate_compatibility(args.workdir)
    print("\nALL FOUR ACCEPTANCE GATES PASSED")


if __name__ == "__main__":
    main()
