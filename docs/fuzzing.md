# Coverage-guided fuzzing

Stage 3 adds coverage-guided fuzzing next to the seeded mutation fuzzer in
`tests/test_relay_fuzz.py`. Built by Akai Tek SI Lab.

## Targets

`fuzz/fuzz_toolpin.py` is one Atheris (libFuzzer) harness. The first byte of each input
chooses the target and the rest is the payload, so one corpus covers all of them:

| Selector | Target | What is checked |
|---|---|---|
| 0 | `relay-parse` | `parse_message()` never raises on arbitrary bytes |
| 1 | `relay-client` | client to server relay: only checked calls are forwarded, replies are JSON-RPC 2.0 |
| 2 | `relay-server` | server to client relay: output is well-formed, the known secret is redacted, no request is answered twice |
| 3 | `screen` | injection screening at every location is deterministic and never raises |
| 4 | `redact` | redaction never raises and the known secret never survives |
| 5 | `policy` | policy loading (JSON or YAML) fails only with `PolicyError`; call checks never raise |
| 6 | `canonical` | canonical JSON is idempotent and hashes are stable |

`fuzz/make_corpus.py` writes the starting corpus from `conformance/fuzz-seeds.json`
(with the `$SECRET` and `$INJECTION` placeholders filled in), plus a few policy and text
seeds.

## Run locally

With Atheris (coverage-guided, libFuzzer):

```bash
pip install -e . atheris
python fuzz/make_corpus.py fuzz/corpus
python fuzz/fuzz_toolpin.py fuzz/corpus -max_total_time=600
```

Without Atheris, the standard-library fallback runner uses the same harness and seeds and
keeps inputs that reach new lines of toolpin code:

```bash
python fuzz/run_fallback.py --seconds 300
python fuzz/run_fallback.py --runs 50000 --seed 7
```

Both exit non-zero on a crash and save the input under `fuzz/artifacts/`. Replay one with:

```bash
python -c "import sys; sys.path.insert(0, 'fuzz'); import fuzz_toolpin as f; f.TestOneInput(open(sys.argv[1], 'rb').read())" fuzz/artifacts/<file>
```

`pytest tests/test_fuzz_harness.py` runs every seed through every target and a short
fallback run, so the harness itself is checked in normal CI.

## CI

`.github/workflows/fuzz-nightly.yml` runs every night at 19:41 UTC (01:26 Asia/Kathmandu)
and on manual dispatch. It runs Atheris on Python 3.11, 3.12 and 3.13 for 600 seconds each
(the dispatch input `seconds` changes this) and the fallback runner for 300 seconds. The
corpus is cached between runs so coverage carries over. Crashing inputs are uploaded as
workflow artifacts. Every action is pinned to a full commit SHA.
