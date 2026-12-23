#!/usr/bin/env python3
"""Coverage-guided fuzzing without Atheris (standard library only).

Same harness (fuzz/fuzz_toolpin.py), same seeds (conformance/fuzz-seeds.json). Coverage is
the set of (function, line) pairs executed in toolpin's own code, collected with
sys.settrace. An input that reaches new coverage is kept in the corpus and mutated further.
Stops after --seconds or --runs, and exits non-zero if any input makes the harness fail.

  python fuzz/run_fallback.py --seconds 60
  python fuzz/run_fallback.py --runs 20000 --seed 7 --corpus fuzz/corpus
"""

from __future__ import annotations

import argparse
import random
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "fuzz"))
import fuzz_toolpin  # noqa: E402
import make_corpus  # noqa: E402

SRC = str(ROOT / "src" / "toolpin")
INTERESTING = [
    b'"',
    b"{",
    b"}",
    b"[",
    b"]",
    b"\\",
    b":",
    b",",
    b"\n",
    b"\xff",
    b"\x00",
    b"\xed\xa0\x80",
]


class Coverage:
    def __init__(self) -> None:
        self.seen: set[tuple[str, int]] = set()
        self.current: set[tuple[str, int]] = set()

    def trace(self, frame, event, arg):
        if event == "call":
            return self.trace if frame.f_code.co_filename.startswith(SRC) else None
        if event == "line":
            self.current.add((frame.f_code.co_filename, frame.f_lineno))
        return self.trace


def mutate(rng: random.Random, blob: bytes, corpus: list[bytes]) -> bytes:
    b = bytearray(blob)
    if not b:
        b = bytearray([rng.randrange(len(fuzz_toolpin.TARGETS))])
    op = rng.randrange(9)
    if op == 0 and len(b) > 1:  # flip bits
        for _ in range(rng.randint(1, 4)):
            b[rng.randrange(1, len(b))] ^= 1 << rng.randrange(8)
    elif op == 1:  # insert interesting token
        i = rng.randrange(1, len(b) + 1)
        b[i:i] = rng.choice(INTERESTING)
    elif op == 2 and len(b) > 2:  # delete a slice
        i = rng.randrange(1, len(b))
        del b[i : i + rng.randint(1, 8)]
    elif op == 3:  # switch target, keep payload
        b[0] = rng.randrange(len(fuzz_toolpin.TARGETS))
    elif op == 4 and len(b) > 2:  # truncate
        del b[rng.randrange(2, len(b) + 1) :]
    elif op == 5:  # duplicate a slice
        i = rng.randrange(1, len(b) + 1)
        j = min(len(b), i + rng.randint(1, 16))
        b[j:j] = b[i:j]
    elif op == 6:  # splice with another corpus entry
        other = rng.choice(corpus)
        if len(other) > 1 and len(b) > 1:
            i, j = rng.randrange(1, len(b) + 1), rng.randrange(1, len(other))
            b[i:] = other[j:]
    elif op == 7:  # random byte overwrite
        if len(b) > 1:
            b[rng.randrange(1, len(b))] = rng.randrange(256)
    else:  # deep nesting
        d = rng.choice([20, 80, 300])
        b[1:1] = b"[" * d
        b += b"]" * d
    return bytes(b[: fuzz_toolpin.MAX_INPUT])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument(
        "--runs", type=int, default=0, help="stop after this many inputs (0 = no limit)"
    )
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument("--corpus", type=Path, default=None, help="corpus directory (optional)")
    ap.add_argument("--artifacts", type=Path, default=ROOT / "fuzz" / "artifacts")
    args = ap.parse_args()

    rng = random.Random(args.seed)  # noqa: S311 (reproducible fuzzing)
    corpus: list[bytes] = []
    for idx, name in enumerate(fuzz_toolpin.TARGETS):
        corpus += [bytes([idx]) + p for p in make_corpus.seed_payloads()[name]]
    if args.corpus and args.corpus.is_dir():
        corpus += [p.read_bytes() for p in sorted(args.corpus.iterdir()) if p.is_file()]

    cov = Coverage()
    runs = crashes = 0
    start = time.monotonic()
    queue = list(corpus)
    sys.settrace(cov.trace)
    try:
        while True:
            if time.monotonic() - start >= args.seconds:
                break
            if args.runs and runs >= args.runs:
                break
            blob = queue.pop() if queue else mutate(rng, rng.choice(corpus), corpus)
            cov.current = set()
            runs += 1
            try:
                fuzz_toolpin.TestOneInput(blob)
            except Exception:
                sys.settrace(None)
                crashes += 1
                args.artifacts.mkdir(parents=True, exist_ok=True)
                path = args.artifacts / f"crash-{runs}-{blob[:1].hex()}"
                path.write_bytes(blob)
                traceback.print_exc()
                target = fuzz_toolpin.TARGETS[blob[0] % len(fuzz_toolpin.TARGETS)] if blob else "-"
                print(f"CRASH in target {target}: saved {path}", file=sys.stderr)
                return 1
            new = cov.current - cov.seen
            if new:
                cov.seen |= new
                corpus.append(blob)
    finally:
        sys.settrace(None)
    dt = time.monotonic() - start
    print(
        f"fallback fuzzer: {runs} runs in {dt:.1f}s ({runs / max(dt, 1e-9):.0f}/s), "
        f"corpus {len(corpus)}, coverage {len(cov.seen)} lines, crashes {crashes}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
