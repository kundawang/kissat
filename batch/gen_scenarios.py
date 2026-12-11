#!/usr/bin/env python3
"""Deterministically generate the high-density acceptance workload.

Produces <count> DIMACS CNF files in <out-dir>.  Every scenario has a high
clause/variable density (12x-18x) with 6-9 literals per clause; a fixed
fraction forces a contradiction so the workload mixes SATISFIABLE and
UNSATISFIABLE verdicts.  The absolute size is bounded so 2500 scenarios
fit the 3-second run-quality gate while remaining genuinely dense.
"""

import argparse
import os
import random


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--count", type=int, default=2500)
    ap.add_argument("--seed", type=int, default=3000)
    ap.add_argument("--nv-min", type=int, default=50)
    ap.add_argument("--nv-max", type=int, default=80)
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    for i in range(args.count):
        rng = random.Random(args.seed + i)
        nv = rng.randint(args.nv_min, args.nv_max)
        nc = int(nv * rng.uniform(12, 18))
        clen = rng.randint(6, min(9, nv))
        force_unsat = (i % 37 == 0)
        path = os.path.join(args.out_dir, f"s{i:04d}.cnf")
        with open(path, "w") as f:
            f.write(f"p cnf {nv} {nc}\n")
            clauses = nc - 2 if force_unsat else nc
            if force_unsat:
                f.write("1 0\n-1 0\n")
            for _ in range(clauses):
                lits = rng.sample(range(1, nv + 1), clen)
                f.write(" ".join(
                    str(x if rng.random() < 0.5 else -x) for x in lits))
                f.write(" 0\n")
    print(f"wrote {args.count} high-density scenarios to {args.out_dir}")


if __name__ == "__main__":
    main()
