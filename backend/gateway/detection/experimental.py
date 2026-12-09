from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import spacy

from .analyzer import (
    COMPILED_SIGNATURES,
    Detector,
    _valid_bank_card,
    _valid_inn,
    _valid_jwt,
    _valid_snils,
)
from .types import DetectorError, Finding

_CONTEXTUAL_CUE_RE = re.compile(
    r"(?:налогоплательщик\w*|реквизит\w*|контрагент\w*|пенсионн\w*|страхов\w*\s+свидетельств\w*|taxpayer|tax\s+id)",
    re.IGNORECASE,
)
_INN_CANDIDATE_RE = re.compile(r"(?<!\d)(\d{10}|\d{12})(?!\d)")
_SNILS_CANDIDATE_RE = re.compile(r"(?<!\d)(\d{3}[-\s]?\d{3}[-\s]?\d{3}[-\s]?\d{2})(?!\d)")
_CONTEXT_WINDOW_CHARS = 48


class PrivacyFilterAdapter(Protocol):
    def analyze(self, messages: list[dict]) -> list[Finding]: ...


@dataclass(frozen=True, slots=True)
class IndirectEntity:
    label: str
    start: int
    end: int
    text: str
    source: str = "opf"


@dataclass(frozen=True, slots=True)
class OpenAIPrivacyFilterSpan:
    label: str
    start: int
    end: int
    text: str
    mapped_category: str | None


_INDIRECT_OPF_LABELS = frozenset({"private_person", "private_address", "private_date", "private_url"})

def _trim_account_span(start: int, end: int, span_text: str) -> tuple[int, int, str, str | None]:
    lead_trim = 0
    while lead_trim < len(span_text) and not span_text[lead_trim].isdigit():
        lead_trim += 1
    trail_trim = 0
    while trail_trim < (len(span_text) - lead_trim) and not span_text[len(span_text) - 1 - trail_trim].isdigit():
        trail_trim += 1
    trimmed = span_text[lead_trim : len(span_text) - trail_trim]
    t_start = start + lead_trim
    t_end = end - trail_trim
    if _valid_bank_card(trimmed):
        return t_start, t_end, trimmed, "BANK_CARD"
    if _valid_inn(trimmed):
        return t_start, t_end, trimmed, "INN"
    if _valid_snils(trimmed):
        return t_start, t_end, trimmed, "SNILS"
    return start, end, span_text, None


def _map_opf_span(label: str, span_text: str) -> str | None:
    if label == "private_email":
        return "EMAIL"
    if label == "private_phone":
        return "PHONE"
    if label == "secret":
        if _valid_jwt(span_text):
            return "JWT"
        for category, _recognizer, pattern in COMPILED_SIGNATURES:
            if category == "API_KEY" and pattern.search(span_text):
                return "API_KEY"
        return "ACCESS_TOKEN"
    if label == "account_number":
        _, _, _, mapped = _trim_account_span(0, len(span_text), span_text)
        return mapped
    return None


class OpenAIPrivacyFilterAdapter:
    """Adapter for local OpenAI Privacy Filter (OPF) checkpoints."""

    def __init__(
        self,
        checkpoint_path: str | Path,
        *,
        device: str = "cpu",
        decode_mode: str = "viterbi",
        opf_client=None,
    ) -> None:
        self.checkpoint_path = Path(checkpoint_path) if checkpoint_path else Path("")
        self.device = device
        self.decode_mode = decode_mode
        if opf_client is not None:
            self._client = opf_client
            return

        if not checkpoint_path or not self.checkpoint_path.is_dir():
            raise DetectorError("opf_checkpoint_missing")
        if not (self.checkpoint_path / "config.json").is_file() or not any(
            self.checkpoint_path.glob("*.safetensors")
        ):
            raise DetectorError("opf_checkpoint_missing")

        try:
            from opf import OPF
        except ImportError as exc:
            raise DetectorError("opf_not_installed") from exc

        self._client = OPF(
            model=str(self.checkpoint_path),
            device=device,
            output_mode="typed",
            decode_mode=decode_mode,
        )

    def predict_raw(self, text: str) -> tuple[list[OpenAIPrivacyFilterSpan], str | None]:
        if not text:
            return [], None
        result = self._client.redact(text)
        warning = getattr(result, "warning", None)
        spans: list[OpenAIPrivacyFilterSpan] = []
        raw_spans = getattr(result, "detected_spans", None) or getattr(result, "spans", ()) or ()
        for span in raw_spans:
            label = str(getattr(span, "label", ""))
            start = int(getattr(span, "start", -1))
            end = int(getattr(span, "end", -1))
            span_text = str(getattr(span, "text", ""))
            mapped_category = _map_opf_span(label, span_text)
            spans.append(
                OpenAIPrivacyFilterSpan(
                    label=label,
                    start=start,
                    end=end,
                    text=span_text,
                    mapped_category=mapped_category,
                )
            )
        return spans, warning

    def analyze(self, messages: list[dict]) -> list[Finding]:
        findings: list[Finding] = []
        for idx, msg in enumerate(messages):
            content = msg.get("content")
            if not isinstance(content, str) or not content:
                continue
            spans, _warning = self.predict_raw(content)
            text_len = len(content)
            for span in spans:
                if span.mapped_category is None:
                    continue
                f_start, f_end = span.start, span.end
                if span.label == "account_number":
                    f_start, f_end, _, _ = _trim_account_span(span.start, span.end, span.text)
                if not (0 <= f_start < f_end <= text_len):
                    continue
                findings.append(
                    Finding(
                        message_index=idx,
                        start=f_start,
                        end=f_end,
                        category=span.mapped_category,
                        score=0.9,
                        recognizer_id=f"opf-{span.label}-v1",
                    )
                )
        return findings

    def extract_indirect_entities(self, text: str) -> list[IndirectEntity]:
        spans, _warning = self.predict_raw(text)
        entities: list[IndirectEntity] = []
        text_len = len(text)
        for span in spans:
            if not (0 <= span.start < span.end <= text_len):
                continue
            if span.label in _INDIRECT_OPF_LABELS or (
                span.label == "account_number" and span.mapped_category is None
            ):
                entities.append(
                    IndirectEntity(
                        label=span.label,
                        start=span.start,
                        end=span.end,
                        text=span.text,
                    )
                )
        return entities


class ExperimentalPrivacyFilter:
    """Opt-in contextual + local spaCy NER research profile (disabled by default)."""

    def __init__(
        self,
        baseline: Detector | None = None,
        *,
        enable_ner: bool = True,
        adapters: list[PrivacyFilterAdapter] | None = None,
    ) -> None:
        self.baseline = baseline or Detector()
        self.enable_ner = enable_ner
        self.adapters = list(adapters or [])
        self._ner_models: list[tuple[str, object]] = []
        if self.enable_ner:
            for model_name in ("ru_core_news_sm", "en_core_web_sm"):
                try:
                    self._ner_models.append((model_name, spacy.load(model_name)))
                except OSError:
                    continue

    def _contextual_ru_pii(self, message_index: int, text: str) -> list[Finding]:
        findings: list[Finding] = []
        for cue in _CONTEXTUAL_CUE_RE.finditer(text):
            window_start = cue.end()
            window_end = min(len(text), window_start + _CONTEXT_WINDOW_CHARS)
            window = text[window_start:window_end]

            for match in _INN_CANDIDATE_RE.finditer(window):
                candidate = match.group(1)
                if _valid_inn(candidate):
                    findings.append(
                        Finding(
                            message_index=message_index,
                            start=window_start + match.start(1),
                            end=window_start + match.end(1),
                            category="INN",
                            score=0.95,
                            recognizer_id="contextual-ru-pii-v1",
                        )
                    )

            for match in _SNILS_CANDIDATE_RE.finditer(window):
                candidate = match.group(1)
                if _valid_snils(candidate):
                    findings.append(
                        Finding(
                            message_index=message_index,
                            start=window_start + match.start(1),
                            end=window_start + match.end(1),
                            category="SNILS",
                            score=0.95,
                            recognizer_id="contextual-ru-pii-v1",
                        )
                    )
        return findings

    def extract_indirect_entities(self, text: str) -> list[dict]:
        entities: list[dict] = []
        seen: set[tuple[int, int, str]] = set()
        for model_name, nlp in self._ner_models:
            doc = nlp(text)
            for ent in doc.ents:
                if ent.label_ in {"PER", "PERSON", "ORG", "LOC", "GPE"}:
                    key = (ent.start_char, ent.end_char, ent.label_)
                    if key not in seen:
                        seen.add(key)
                        entities.append(
                            {
                                "start": ent.start_char,
                                "end": ent.end_char,
                                "label": ent.label_,
                                "text": ent.text,
                                "model": model_name,
                            }
                        )
        return entities

    def analyze(self, messages: list[dict], dictionaries: list[dict] | None = None) -> list[Finding]:
        combined: list[Finding] = list(self.baseline.analyze(messages, dictionaries or []))
        for idx, msg in enumerate(messages):
            content = msg.get("content")
            if isinstance(content, str) and content:
                combined.extend(self._contextual_ru_pii(idx, content))

        for adapter in self.adapters:
            combined.extend(adapter.analyze(messages))

        deduped: list[Finding] = []
        seen: set[tuple[int, int, int, str]] = set()
        for finding in combined:
            key = (finding.message_index, finding.start, finding.end, finding.category)
            if key not in seen:
                seen.add(key)
                deduped.append(finding)
        deduped.sort(key=lambda f: (f.message_index, f.start, f.end, f.category))
        return deduped
