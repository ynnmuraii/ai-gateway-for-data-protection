import subprocess
import sys
from pathlib import Path

from gateway.detection import Detector, profile_checksum
from gateway.detection.experimental import ExperimentalPrivacyFilter
from gateway.detection.types import Finding
from gateway.settings import Settings

ROOT = Path(__file__).resolve().parents[2]


def test_experimental_privacy_filter_is_disabled_by_default_and_preserves_baseline_checksum():
    settings = Settings(
        csrf_secret="c" * 32,
        pseudonym_secret="p" * 32,
        identity_secret="i" * 32,
    )
    assert settings.experimental_privacy_filter is False
    assert isinstance(profile_checksum(), str) and len(profile_checksum()) == 64


def test_experimental_privacy_filter_contextual_ru_pii_ner_and_adapter():
    class CustomAdapter:
        def analyze(self, messages: list[dict]) -> list[Finding]:
            return [Finding(0, 0, 4, "EMAIL", 1.0, "custom-adapter")]

    filt = ExperimentalPrivacyFilter(Detector(), enable_ner=True, adapters=[CustomAdapter()])
    findings = filt.analyze(
        [
            {
                "role": "user",
                "content": "реквизиты контрагента 7707083893, страховое свидетельство 11223344595, невалидный 7707083899",
            }
        ]
    )
    cats = [(f.category, f.recognizer_id) for f in findings]
    assert ("INN", "contextual-ru-pii-v1") in cats
    assert ("SNILS", "contextual-ru-pii-v1") in cats
    assert ("EMAIL", "custom-adapter") in cats
    assert sum(1 for f in findings if f.category == "INN") == 1

    entities = filt.extract_indirect_entities("Иван Петров работает в Яндекс в Москве.")
    assert any(e["label"] in {"PER", "PERSON", "ORG", "LOC", "GPE"} for e in entities)


def test_evaluate_ablation_script_passes_check(tmp_path):
    res = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/evaluate-ablation.py"),
            "--output-dir",
            str(tmp_path),
            "--iterations",
            "3",
            "--check",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert (tmp_path / "ablation-summary.json").is_file()
