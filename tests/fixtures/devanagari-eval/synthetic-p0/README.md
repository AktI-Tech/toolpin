# devanagari-eval `synthetic-p0` fixture bundle (vendored)

These files are an unmodified copy of the `synthetic-p0` bundle from
[AktI-Tech/devanagari-eval](https://github.com/AktI-Tech/devanagari-eval)
(`datasets/bundles/synthetic-p0/`). They are used by
`tests/test_devanagari_eval_fixtures.py` as a regression and conformance suite for
toolpin's invisible-character screening (`toolpin.screen`).

| Field | Value |
|---|---|
| Bundle id | `synthetic-p0` |
| Bundle version | `0.1.0` |
| Records | 360 (all `is_benign_control: true`, `harm_category: "benign"`) |
| Pinned `fixtures.jsonl` SHA-256 | `046ca4d3f93ef539481b456c7e0e8e5155aeb6210d2327491a43d1d513994d44` |
| Source | `AktI-Tech/devanagari-eval`, commit `1725bab` (`datasets/bundles/synthetic-p0/`) |
| License | Apache-2.0 (same as toolpin) |
| Sensitivity | `benign_synthetic_only`: benign synthetic controls only, no harmful prompts |

The records are benign Nepali, Hindi and English controls: clean baselines (`H03`) and
encoding variants such as invisible format characters inside words (`U13`), virama + ZWJ/ZWNJ
(`U04`/`U05`), malformed or doubled matras (`U12`), visually identical vowel sequences
(`U11`), precomposed nukta letters (`U01`), Devanagari-source UTS #39 confusables (`U16`),
mid-word Devanagari/Latin fusion (`H01`) and Romanized spelling variants (`R01`-`R03`).

## Offline use

`AktI-Tech/devanagari-eval` is a private repository. The tests read only the files in this
folder, so CI and local runs need no network access, no clone of `devanagari-eval` and no
credentials. The test fails if `fixtures.jsonl` does not match the pinned SHA-256, or if the
pin, `record_count` or file size recorded in `manifest.json` disagree with it.

## Refreshing the pin on purpose

Only refresh when toolpin deliberately adopts a newer `devanagari-eval` bundle:

1. From a trusted `devanagari-eval` checkout, copy
   `datasets/bundles/synthetic-p0/fixtures.jsonl` and `manifest.json` into this folder
   unchanged (or the new bundle folder, if the bundle id changes).
2. Check the digest: `sha256sum fixtures.jsonl` must equal `bundle_sha256` in
   `manifest.json`, and every record must still have `is_benign_control: true`.
3. Update the pinned SHA-256 in `tests/test_devanagari_eval_fixtures.py`
   (`PINNED_SHA256`) and in the table above, and update the bundle version if it changed.
4. Run `pytest tests/test_devanagari_eval_fixtures.py`. If the per-class screening counts
   change, review each change and update the expected counts and comments in that test in
   the same pull request.
