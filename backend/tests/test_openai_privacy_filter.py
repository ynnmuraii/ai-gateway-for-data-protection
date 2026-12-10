from __future__ import annotations

import base64
import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest
from gateway.detection.experimental import (
    IndirectEntity,
    OpenAIPrivacyFilterAdapter,
)
from gateway.detection.types import DetectorError


@dataclass
class _FakeSpan:
    label: str
    start: int
    end: int
    text: str
@dataclass
class _FakeResult:
    detected_spans: list[_FakeSpan]
    warning: str | None = None


class _FakeOPFClient:
    def __init__(self, result_by_text: dict[str, _FakeResult]) -> None:
        self._result_by_text = result_by_text

    def redact(self, text: str) -> _FakeResult:
        return self._result_by_text.get(text, _FakeResult(detected_spans=[], warning=None))


def _load_eval_module():
    script_path = Path(__file__).resolve().parents[2] / "scripts" / "evaluate-openai-privacy-filter.py"
    spec = importlib.util.spec_from_file_location("eval_opf", script_path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["eval_opf"] = module
    spec.loader.exec_module(module)
    return module


def test_missing_checkpoint_raises_without_network(tmp_path: Path) -> None:
    with pytest.raises(DetectorError, match="opf_checkpoint_missing"):
        OpenAIPrivacyFilterAdapter(tmp_path / "nonexistent")

    empty_dir = tmp_path / "empty_ckpt"
    empty_dir.mkdir()
    (empty_dir / "config.json").write_text("{}", encoding="utf-8")
    with pytest.raises(DetectorError, match="opf_checkpoint_missing"):
        OpenAIPrivacyFilterAdapter(empty_dir)


def test_adapter_maps_all_eight_opf_labels() -> None:
    jwt_token = (
        base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
        + "."
        + base64.urlsafe_b64encode(b'{"sub":"123"}').decode().rstrip("=")
        + ".sig1234567890abcdef"
    )
    api_key = "sk-proj-1234567890abcdefghijklmnop"
    generic_secret = "Winter2026!Secret"
    email = "alice@example.com"
    phone = "+1-415-555-0199"
    inn = "7707083893"
    snils = "112-233-445 95"
    unmapped_acc = "40817810099910004312"
    person = "Alice Smith"
    address = "742 Evergreen Terrace"
    date = "1990-05-14"
    url = "https://internal.corp.local/u/1"

    text = (
        f"{email} | {phone} | {jwt_token} | {api_key} | {generic_secret} | "
        f"{inn} | {snils} | {unmapped_acc} | {person} | {address} | {date} | {url}"
    )

    def span(label: str, val: str) -> _FakeSpan:
        s = text.index(val)
        return _FakeSpan(label=label, start=s, end=s + len(val), text=val)

    fake_client = _FakeOPFClient(
        {
            text: _FakeResult(
                detected_spans=[
                    span("private_email", email),
                    span("private_phone", phone),
                    span("secret", jwt_token),
                    span("secret", api_key),
                    span("secret", generic_secret),
                    span("account_number", inn),
                    span("account_number", snils),
                    span("account_number", unmapped_acc),
                    span("private_person", person),
                    span("private_address", address),
                    span("private_date", date),
                    span("private_url", url),
                ]
            )
        }
    )

    adapter = OpenAIPrivacyFilterAdapter("", opf_client=fake_client)
    findings = adapter.analyze([{"role": "user", "content": text}])
    categories = [f.category for f in findings]
    assert categories == ["EMAIL", "PHONE", "JWT", "API_KEY", "ACCESS_TOKEN", "INN", "SNILS"]

    indirect = adapter.extract_indirect_entities(text)
    assert [e.label for e in indirect] == [
        "account_number",
        "private_person",
        "private_address",
        "private_date",
        "private_url",
    ]
    assert all(isinstance(e, IndirectEntity) for e in indirect)

def test_adapter_drops_out_of_bounds_spans_on_decoded_mismatch() -> None:
    text = "short text"
    fake_client = _FakeOPFClient(
        {
            text: _FakeResult(
                detected_spans=[
                    _FakeSpan("private_email", -1, 5, "short"),
                    _FakeSpan("private_email", 0, 999, "overflow"),
                    _FakeSpan("private_person", 0, 999, "overflow"),
                ],
                warning="decoded_mismatch",
            )
        }
    )
    adapter = OpenAIPrivacyFilterAdapter("", opf_client=fake_client)
    assert adapter.analyze([{"role": "user", "content": text}]) == []
    assert adapter.extract_indirect_entities(text) == []


def test_adapter_trims_account_number_prefix_bleed() -> None:
    text = "Реквизиты: ИНН 7707083893 и СНИЛС 112-233-445 95."
    inn_bleed = "ИНН 7707083893"
    snils_bleed = "СНИЛС 112-233-445 95"
    fake_client = _FakeOPFClient(
        {
            text: _FakeResult(
                detected_spans=[
                    _FakeSpan("account_number", text.index(inn_bleed), text.index(inn_bleed) + len(inn_bleed), inn_bleed),
                    _FakeSpan("account_number", text.index(snils_bleed), text.index(snils_bleed) + len(snils_bleed), snils_bleed),
                ]
            )
        }
    )
    adapter = OpenAIPrivacyFilterAdapter("", opf_client=fake_client)
    findings = adapter.analyze([{"role": "user", "content": text}])
    assert [(f.category, text[f.start : f.end]) for f in findings] == [
        ("INN", "7707083893"),
        ("SNILS", "112-233-445 95"),
    ]


def test_eval_script_helpers_and_report_renderer() -> None:
    mod = _load_eval_module()
    structured = mod.build_structured_corpus(per_category=2, seed=7)
    assert len(structured) == 20
    assert {s.category for s in structured} == set(mod.CATEGORIES_10)

    narrative = mod.build_narrative_corpus()
    assert len(narrative) == 30

    adversarial = mod.build_adversarial_corpus()
    assert any(a.kind == "evasion" for a in adversarial)
    assert any(a.kind == "benign" for a in adversarial)

    eval_res = mod.evaluate_predictions(
        structured[:2],
        lambda _t: ([], [], "decoded_mismatch"),
    )
    assert eval_res["overall"]["fn"] == 2
    assert sum(eval_res["decoded_mismatch_by_lang"].values()) == 2

    md = mod.render_markdown_report(
        {
            "metadata": {
                "platform": "test-os",
                "python_version": "3.12",
                "device": "cpu",
                "structured_samples": 20,
            },
            "exp1_structured": {"production-hybrid": eval_res},
            "exp2_narrative": {
                "production-hybrid": {"ru_recall": 0.5, "en_recall": 0.5, "overall_recall": 0.5}
            },
            "exp3_adversarial": {
                "production-hybrid": {"evasion_detection_rate": 0.7, "benign_fp_rate": 0.0}
            },
            "exp4_decoding": {"f1_delta": 0.01, "latency_delta_ms": 1.2},
            "exp5_performance": {
                "production-hybrid": {
                    "load_time_s": 0.0,
                    "rss_mb": 100.0,
                    "sizes": {
                        "1KiB": {"p50_ms": 1.0, "p95_ms": 1.5},
                        "4KiB": {"p50_ms": 2.0, "p95_ms": 2.5},
                        "16KiB": {"p50_ms": 5.0, "p95_ms": 6.0},
                    },
                }
            },
        }
    )
    assert "OpenAI Privacy Filter" in md
    assert "production-hybrid" in md
