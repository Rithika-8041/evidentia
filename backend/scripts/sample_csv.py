"""Random sample of a large CSV without loading it into memory (reservoir sampling)."""
import argparse
import random

from app.flows.adapters import headerless_header


def main():
    p = argparse.ArgumentParser()
    p.add_argument("source")
    p.add_argument("target")
    p.add_argument("--rows", type=int, default=30_000)
    p.add_argument("--seed", type=int, default=7)
    a = p.parse_args()
    rng, kept, first = random.Random(a.seed), [], None
    with open(a.source, encoding="cp1252", errors="replace", newline="") as f:
        for n, line in enumerate(f):
            if n == 0:
                first = line.lstrip("ï»¿")
                if headerless_header(first) is None:
                    continue
                first = None
            seen = n if first is not None else n + 1
            if len(kept) < a.rows:
                kept.append(line)
            elif (slot := rng.randrange(seen)) < a.rows:
                kept[slot] = line
    with open(a.target, "w", encoding="utf-8", newline="") as f:
        f.writelines(([first] if first else []) + [x if x.endswith("\n") else x + "\n" for x in kept])
    print(f"{len(kept)} rows written to {a.target}")


if __name__ == "__main__":
    main()
