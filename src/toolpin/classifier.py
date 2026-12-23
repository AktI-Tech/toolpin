"""Optional, offline, auditable local prompt-injection classifier (Stage 3).

This module implements a language-neutral sparse linear (logistic regression) text
classifier over Unicode word unigrams, word bigrams, and character n-grams. Model weights,
feature parameters, input limits, and threshold live in a plain JSON file
('toolpin-classifier-v1', validated against 'schemas/classifier-model.v1.schema.json').

Properties:
* 100% local and offline — zero network calls, zero mandatory extra dependencies.
* Fail-closed model loading — JSON only (never pickle/eval); malformed or out-of-range
  model files raise ClassifierError.
* Bounded latency — oversized inputs are capped and evaluated in sliding windows so
  adversarial multi-megabyte payloads cannot cause CPU exhaustion.
* Pluggable — callers may supply any object implementing the Classifier protocol.

Built by Akai Tek SI Lab.
"""

from __future__ import annotations

import importlib.resources
import json
import math
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from toolpin.screen import CONFUSABLES, strip_invisible

MODEL_FORMAT = "toolpin-classifier-v1"
NORMALIZATION_NAME = "nfkc_confusables_lower"
MAX_MODEL_BYTES = 16 * 1024 * 1024  # 16 MiB fail-closed cap on model JSON
CLASSIFIER_MODES = ("off", "local")

_WS_RE = re.compile(r"\s+")


class ClassifierError(ValueError):
    """Raised when a classifier configuration or model file is invalid."""


@dataclass(frozen=True)
class ClassifierResult:
    score: float
    flagged: bool
    threshold: float
    truncated: bool = False
    chunks_evaluated: int = 1
    top_features: tuple[tuple[str, float], ...] = ()


@runtime_checkable
class Classifier(Protocol):
    """Protocol for pluggable local prompt-injection classifiers."""

    def score(self, text: str) -> ClassifierResult: ...


def normalize_for_classifier(text: str) -> str:
    """Deterministic Unicode normalization shared between training, inference, and Rust port.

    Steps:
    1. Strip invisible/zero-width/bidi/tag/variation-selector characters.
    2. Unicode NFKC normalization.
    3. Fold common Latin-looking Cyrillic/Greek confusables.
    4. Lowercase.
    5. Collapse runs of whitespace to a single ASCII space and strip ends.
    """
    cleaned = strip_invisible(text)
    cleaned = unicodedata.normalize("NFKC", cleaned).translate(CONFUSABLES).lower()
    return _WS_RE.sub(" ", cleaned).strip()


def tokenize_words(norm_text: str) -> list[str]:
    """Split normalized text into Unicode word tokens (categories L, N, M).

    Keeping combining marks (category M) inside tokens preserves Devanagari vowel signs
    and Arabic diacritics without breaking words apart.
    """
    tokens: list[str] = []
    start: int | None = None
    for i, ch in enumerate(norm_text):
        cat = unicodedata.category(ch)
        is_word = cat[0] in ("L", "N", "M")
        if is_word:
            if start is None:
                start = i
        elif start is not None:
            tokens.append(norm_text[start:i])
            start = None
    if start is not None:
        tokens.append(norm_text[start:])
    return tokens


def extract_features(
    norm_text: str,
    *,
    word_unigrams: bool = True,
    word_bigrams: bool = True,
    char_ngram_min: int = 3,
    char_ngram_max: int = 4,
) -> list[str]:
    """Extract sorted unique binary features from normalized text."""
    if not norm_text:
        return []
    feats: set[str] = set()
    if word_unigrams or word_bigrams:
        words = tokenize_words(norm_text)
        if word_unigrams:
            for w in words:
                if len(w) >= 2:
                    feats.add(f"w:{w}")
        if word_bigrams and len(words) >= 2:
            for i in range(len(words) - 1):
                feats.add(f"b:{words[i]} {words[i + 1]}")
    if char_ngram_min > 0 and char_ngram_max >= char_ngram_min:
        padded = f" {norm_text} "
        plen = len(padded)
        for n in range(char_ngram_min, char_ngram_max + 1):
            if plen < n:
                continue
            for i in range(plen - n + 1):
                gram = padded[i : i + n]
                if gram.strip():
                    feats.add(f"c:{gram}")
    return sorted(feats)


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _sigmoid(z: float) -> float:
    if z >= 60.0:
        return 1.0
    if z <= -60.0:
        return 0.0
    return 1.0 / (1.0 + math.exp(-z))


@dataclass(frozen=True)
class LinearInjectionClassifier:
    """Auditable sparse linear (logistic regression) injection classifier."""

    model_id: str
    version: str
    threshold: float
    bias: float
    weights: dict[str, float]
    word_unigrams: bool = True
    word_bigrams: bool = True
    char_ngram_min: int = 3
    char_ngram_max: int = 4
    l2_normalize: bool = True
    max_chars: int = 16384
    chunk_chars: int = 1024
    chunk_overlap: int = 256

    @classmethod
    def from_dict(
        cls,
        data: Any,
        *,
        threshold_override: float | None = None,
    ) -> LinearInjectionClassifier:
        if not isinstance(data, dict):
            raise ClassifierError("classifier model root must be a JSON object")
        if data.get("format") != MODEL_FORMAT:
            raise ClassifierError(f"unsupported classifier model format: {data.get('format')!r}")
        model_id = data.get("model_id")
        if not isinstance(model_id, str) or not model_id.strip():
            raise ClassifierError("model_id must be a non-empty string")
        version = data.get("version")
        if not isinstance(version, str) or not version.strip():
            raise ClassifierError("version must be a non-empty string")
        if data.get("normalization") != NORMALIZATION_NAME:
            raise ClassifierError(
                f"unsupported normalization: {data.get('normalization')!r} "
                f"(expected {NORMALIZATION_NAME!r})"
            )

        feats_cfg = data.get("features")
        if not isinstance(feats_cfg, dict):
            raise ClassifierError("features must be an object")
        word_unigrams = feats_cfg.get("word_unigrams")
        word_bigrams = feats_cfg.get("word_bigrams")
        l2_normalize = feats_cfg.get("l2_normalize")
        if not all(isinstance(v, bool) for v in (word_unigrams, word_bigrams, l2_normalize)):
            raise ClassifierError(
                "features.word_unigrams, word_bigrams, and l2_normalize must be booleans"
            )
        char_ngram_min = feats_cfg.get("char_ngram_min")
        char_ngram_max = feats_cfg.get("char_ngram_max")
        if not (_is_int(char_ngram_min) and _is_int(char_ngram_max)):
            raise ClassifierError("features.char_ngram_min and char_ngram_max must be integers")
        if not (2 <= char_ngram_min <= char_ngram_max <= 6):
            raise ClassifierError("features.char_ngram_min/max must satisfy 2 <= min <= max <= 6")

        limits = data.get("limits")
        if not isinstance(limits, dict):
            raise ClassifierError("limits must be an object")
        max_chars = limits.get("max_chars")
        chunk_chars = limits.get("chunk_chars")
        chunk_overlap = limits.get("chunk_overlap")
        if not (_is_int(max_chars) and _is_int(chunk_chars) and _is_int(chunk_overlap)):
            raise ClassifierError("limits.max_chars, chunk_chars, chunk_overlap must be integers")
        if not (64 <= max_chars <= 1048576):
            raise ClassifierError("limits.max_chars must be in [64, 1048576]")
        if not (64 <= chunk_chars <= 65536):
            raise ClassifierError("limits.chunk_chars must be in [64, 65536]")
        if not (0 <= chunk_overlap < chunk_chars):
            raise ClassifierError("limits.chunk_overlap must satisfy 0 <= overlap < chunk_chars")

        threshold = data.get("threshold")
        if not _is_finite_number(threshold) or not (0.0 < float(threshold) < 1.0):
            raise ClassifierError("threshold must be a finite number strictly between 0 and 1")
        if threshold_override is not None:
            if not _is_finite_number(threshold_override) or not (
                0.0 < float(threshold_override) < 1.0
            ):
                raise ClassifierError(
                    "classifier threshold override must be a finite number strictly between 0 and 1"
                )
            threshold = float(threshold_override)
        else:
            threshold = float(threshold)

        bias = data.get("bias")
        if not _is_finite_number(bias):
            raise ClassifierError("bias must be a finite number")

        raw_weights = data.get("weights")
        if not isinstance(raw_weights, dict) or not raw_weights:
            raise ClassifierError("weights must be a non-empty object")
        weights: dict[str, float] = {}
        for k, v in raw_weights.items():
            if not isinstance(k, str) or len(k) < 3 or k[:2] not in ("w:", "b:", "c:"):
                raise ClassifierError(f"invalid weight feature key: {k!r}")
            if not _is_finite_number(v):
                raise ClassifierError(f"weight for {k!r} must be a finite number")
            weights[k] = float(v)

        return cls(
            model_id=model_id,
            version=version,
            threshold=threshold,
            bias=float(bias),
            weights=weights,
            word_unigrams=word_unigrams,
            word_bigrams=word_bigrams,
            char_ngram_min=char_ngram_min,
            char_ngram_max=char_ngram_max,
            l2_normalize=l2_normalize,
            max_chars=max_chars,
            chunk_chars=chunk_chars,
            chunk_overlap=chunk_overlap,
        )

    @classmethod
    def from_json_text(
        cls,
        raw_text: str,
        *,
        threshold_override: float | None = None,
    ) -> LinearInjectionClassifier:
        try:
            data = json.loads(raw_text)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ClassifierError(f"invalid classifier model JSON: {exc}") from exc
        return cls.from_dict(data, threshold_override=threshold_override)

    @classmethod
    def from_json_file(
        cls,
        path: str | Path,
        *,
        threshold_override: float | None = None,
    ) -> LinearInjectionClassifier:
        p = Path(path)
        try:
            size = p.stat().st_size
        except OSError as exc:
            raise ClassifierError(f"cannot read classifier model {p}: {exc}") from exc
        if size > MAX_MODEL_BYTES:
            raise ClassifierError(
                f"classifier model {p} exceeds {MAX_MODEL_BYTES} bytes ({size} bytes)"
            )
        try:
            raw = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ClassifierError(f"cannot read classifier model {p}: {exc}") from exc
        return cls.from_json_text(raw, threshold_override=threshold_override)

    def _chunks(self, norm_text: str) -> tuple[list[str], bool]:
        truncated = False
        if len(norm_text) > self.max_chars:
            norm_text = norm_text[: self.max_chars]
            truncated = True
        if len(norm_text) <= self.chunk_chars:
            return [norm_text], truncated
        step = self.chunk_chars - self.chunk_overlap
        chunks: list[str] = []
        pos = 0
        while pos < len(norm_text):
            chunk = norm_text[pos : pos + self.chunk_chars]
            chunks.append(chunk)
            if pos + self.chunk_chars >= len(norm_text):
                break
            pos += step
        return chunks, truncated

    def _score_chunk(self, chunk: str) -> tuple[float, tuple[tuple[str, float], ...]]:
        feats = extract_features(
            chunk,
            word_unigrams=self.word_unigrams,
            word_bigrams=self.word_bigrams,
            char_ngram_min=self.char_ngram_min,
            char_ngram_max=self.char_ngram_max,
        )
        if not feats:
            return _sigmoid(self.bias), ()
        scale = (1.0 / math.sqrt(len(feats))) if self.l2_normalize else 1.0
        z = self.bias
        contribs: list[tuple[str, float]] = []
        weights = self.weights
        for f in feats:
            w = weights.get(f)
            if w is not None:
                c = w * scale
                z += c
                if c > 0.0:
                    contribs.append((f, c))
        contribs.sort(key=lambda kv: (-kv[1], kv[0]))
        return _sigmoid(z), tuple(contribs[:5])

    def score(self, text: str) -> ClassifierResult:
        if not text:
            return ClassifierResult(
                score=0.0,
                flagged=False,
                threshold=self.threshold,
                truncated=False,
                chunks_evaluated=0,
            )
        raw_cap = self.max_chars * 4
        raw_truncated = len(text) > raw_cap
        bounded = text[:raw_cap] if raw_truncated else text
        norm = normalize_for_classifier(bounded)
        if not norm:
            return ClassifierResult(
                score=0.0,
                flagged=False,
                threshold=self.threshold,
                truncated=raw_truncated,
                chunks_evaluated=0,
            )
        chunks, norm_truncated = self._chunks(norm)
        best_score = -1.0
        best_feats: tuple[tuple[str, float], ...] = ()
        for ch in chunks:
            sc, feats = self._score_chunk(ch)
            if sc > best_score:
                best_score = sc
                best_feats = feats
        return ClassifierResult(
            score=best_score,
            flagged=best_score >= self.threshold,
            threshold=self.threshold,
            truncated=raw_truncated or norm_truncated,
            chunks_evaluated=len(chunks),
            top_features=best_feats,
        )


def load_default_classifier(
    *,
    threshold_override: float | None = None,
) -> LinearInjectionClassifier:
    """Load the bundled toolpin-classifier-v1 JSON model from package data."""
    try:
        resource = importlib.resources.files("toolpin.data").joinpath(
            "injection_classifier.v1.json"
        )
        raw = resource.read_text(encoding="utf-8")
    except (OSError, ModuleNotFoundError, UnicodeDecodeError) as exc:
        raise ClassifierError(f"cannot load bundled classifier model: {exc}") from exc
    return LinearInjectionClassifier.from_json_text(raw, threshold_override=threshold_override)


def build_classifier(
    mode: str = "off",
    model_path: str | Path | None = None,
    threshold: float | None = None,
) -> LinearInjectionClassifier | None:
    """Construct a local classifier from CLI/policy settings, or None when mode is 'off'."""
    if mode not in CLASSIFIER_MODES:
        raise ClassifierError(f"classifier mode must be one of {CLASSIFIER_MODES}, got {mode!r}")
    if mode == "off":
        return None
    if model_path:
        return LinearInjectionClassifier.from_json_file(model_path, threshold_override=threshold)
    return load_default_classifier(threshold_override=threshold)
