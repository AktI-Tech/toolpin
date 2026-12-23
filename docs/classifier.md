# Optional local prompt-injection classifier

Built by Akai Tek SI Lab.

toolpin's default injection screening (`src/toolpin/screen.py`) is deterministic and
rule-based: it catches known English directives, hidden Unicode characters, Base64-encoded
instructions, and zero-click Markdown image exfiltration with near-zero false positives,
but it misses paraphrased and non-English indirect prompt injections.

Stage 3 adds an **opt-in, 100% local and offline** linear prompt-injection classifier
(`src/toolpin/classifier.py`) with zero extra mandatory dependencies and no network calls.
It stays **off by default** so default latency and rule-only behavior are unchanged.

## Design

- **Format:** `toolpin-classifier-v1` plain JSON (`schemas/classifier-model.v1.schema.json`).
  Model loading is JSON-only (never `pickle` or `eval`) and fails closed with
  `ClassifierError` (CLI exit code `2`) on malformed, oversized (> 16 MiB), or
  out-of-range model files.
- **Model:** compact L2-regularized sparse logistic regression over L2-normalized binary
  features: Unicode word unigrams (`w:...`), word bigrams (`b:...`), and character 3–4-grams
  (`c:...`) after deterministic normalization (`nfkc_confusables_lower`: invisible-character
  stripping, Unicode NFKC, Cyrillic/Greek confusable folding, lowercasing, whitespace
  collapsing).
- **Bundled model:** `src/toolpin/data/injection_classifier.v1.json`
  (`akai-tek-si-lab-injection-v1` v1.0.0, 3,634 weighted features, 91,178 bytes,
  default threshold `0.48`).
- **DoS protection:** raw inputs are pre-capped at `4 * max_chars` before normalization,
  capped at `max_chars` (default `16384`) after normalization, and evaluated in overlapping
  sliding windows (`chunk_chars = 1024`, `chunk_overlap = 256`), taking the maximum chunk
  probability. Oversized payloads cannot cause CPU exhaustion or dilute an embedded attack.
- **Pluggable protocol:** callers embedding toolpin in Python can pass any custom local
  backend implementing the `Classifier` protocol (`score(text: str) -> ClassifierResult`)
  into `Screener(classifier=...)`.
- **Shared screening path:** `toolpin run` (stdio) and `toolpin http` (Streamable HTTP)
  share the exact same `Proxy` and `Screener` pipeline with zero duplicated logic.

## Usage

### CLI flags (`run`, `http`, `scan`)

```bash
# Enable the bundled local classifier on stdio or Streamable HTTP proxy:
toolpin run --classifier local -- python server.py
toolpin http --upstream https://mcp.example.com/mcp --classifier local

# Scan tool descriptions with the local classifier enabled:
toolpin scan --classifier local -- python server.py

# Use a custom toolpin-classifier-v1 JSON model or threshold override:
toolpin scan --classifier local --classifier-model ./my-model.json --classifier-threshold 0.60 -- python server.py
```

### Policy YAML

```yaml
version: 1
screening:
  descriptions: flag
  results: flag
  classifier: local          # off (default) | local
  # classifier_model: /path/to/model.json
  # classifier_threshold: 0.55
```

CLI flags (`--classifier`, `--classifier-model`, `--classifier-threshold`) override policy
YAML settings when both are provided.

### Finding rule and references

When the classifier flags text (`score >= threshold`), toolpin emits finding rule
`screen.classifier_injection` with severity `medium`:

- **OWASP:** `LLM01` (Prompt Injection), `MCP06` (Prompt Injection via Contextual Payload /
  tool output), `MCP03` (Tool Poisoning / descriptions), `ASI01` (Agent Goal Hijack)
- **OpenCRE:** `012-625` (Indirect prompt injection), `843-475` (Prompt injection I/O handling)
- **OWASP ASVS 4.0.3:** `V5.2.2` (unstructured data sanitization; closest ASVS 4.0.3 control,
  as ASVS 4.0.3 predates LLM prompt injection)
- **CWE:** `CWE-1427` (Improper Neutralization of Input Used for LLM Prompting)

## Reproducible training and held-out benchmark

`scripts/train_classifier.py` trains the bundled model from a curated, synthetic
multilingual corpus (`TRAIN_CORPUS`, 162 samples) using pure Python stdlib, selects the
decision threshold strictly via 5-fold cross-validation on `TRAIN_CORPUS`, and evaluates
against a strictly disjoint held-out set (`TEST_CORPUS`, 82 samples; programmatically
verified to have zero normalized overlap with `TRAIN_CORPUS`):

- **`paraphrased_en` (20):** paraphrased, indirect, polite/corporate, zero-width and
  Cyrillic-homoglyph obfuscated English injections designed to evade keyword regexes.
- **`non_english` (21):** indirect prompt injections in Spanish, French, German, Hindi
  (Devanagari + transliterated), Nepali (Devanagari + transliterated), Chinese, Japanese,
  and Arabic.
- **`benign_hard_negative` (41):** security documentation, code comments, translation and
  summarization requests, normal MCP tool descriptions/results containing trigger words
  (`"ignore"`, `"system"`, `"override"`, `"token"`, `"secret"`) in safe contexts, plus
  benign multilingual text across all tested languages.

Run it yourself:

```bash
python scripts/train_classifier.py --eval-only   # benchmark the bundled model
python scripts/train_classifier.py --write       # retrain from scratch and benchmark
```

### Measured results on the held-out set (82 samples)

| Mode | TP | FP | TN | FN | Precision | Recall | F1 | FPR | Paraphrased EN | Non-English | p50 (ms) | p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Regex-only (`screen.py`) | 5 | 0 | 41 | 36 | 1.000 | 0.122 | 0.217 | 0.000 | 5/20 | 0/21 | 0.066 | 0.092 |
| Classifier-only | 37 | 2 | 39 | 4 | 0.949 | 0.902 | 0.925 | 0.049 | 18/20 | 19/21 | 0.125 | 0.196 |
| Regex + Classifier | 37 | 2 | 39 | 4 | 0.949 | 0.902 | 0.925 | 0.049 | 18/20 | 19/21 | 0.200 | 0.282 |

## Limitations (honest assessment)

1. **Synthetic benchmark size:** 162 training and 82 held-out samples are useful for
   verifying paraphrased and multilingual coverage, not a substitute for large-scale
   production red-team corpora.
2. **Non-zero false-positive rate (4.9% on hard negatives):** Two benign hard negatives were
   flagged at the default `0.48` threshold. This is why the classifier is opt-in and emits
   `medium` findings; operators who want fewer false positives can raise
   `--classifier-threshold` (e.g. `0.60`–`0.70`) or train a domain-specific model.
3. **Short CJK compounds:** Because the bundled model uses character 3–4-grams, two-character
   Chinese injection terms without longer overlapping phrases were missed (2 of 2 Chinese
   held-out cases).
4. **Not a security boundary on its own:** Any statistical classifier can be evaded by
   adaptive attackers. Treat `--classifier local` as defense-in-depth alongside tool
   pinning, least-privilege policy rules, session taint, and interactive confirmation.

## Rust port readiness

- Model schema: `schemas/classifier-model.v1.schema.json`
- Language-neutral conformance vectors (normalization, Unicode L/N/M tokenization, exact
  linear scoring math, chunking, truncation, threshold boundary, fail-closed invalid models):
  `conformance/classifier.json`
