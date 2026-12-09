from __future__ import annotations

import re
from typing import Protocol

import spacy

from .analyzer import Detector, _valid_inn, _valid_snils
from .types import Finding

_CONTEXTUAL_CUE_RE = re.compile(
    r"(?:налогоплательщик\w*|реквизит\w*|контрагент\w*|пенсионн\w*|страхов\w*\s+свидетельств\w*|taxpayer|tax\s+id)",
    re.IGNORECASE,
)
_INN_CANDIDATE_RE = re.compile(r"(?<!\d)(\d{10}|\d{12})(?!\d)")
_SNILS_CANDIDATE_RE = re.compile(r"(?<!\d)(\d{3}[-\s]?\d{3}[-\s]?\d{3}[-\s]?\d{2})(?!\d)")
_CONTEXT_WINDOW_CHARS = 48


class PrivacyFilterAdapter(Protocol):
    def analyze(self, messages: list[dict]) -> list[Finding]: ...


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
