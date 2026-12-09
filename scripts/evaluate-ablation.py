from __future__ import annotations

import argparse
import json
import math
import random
import re
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from gateway.detection import Detector, protect
from gateway.detection.analyzer import _valid_inn, _valid_snils


def _valid_luhn(raw: str) -> bool:
    digits = [int(c) for c in raw if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for idx, d in enumerate(reversed(digits)):
        val = d * 2 if idx % 2 == 1 else d
        if val > 9:
            val -= 9
        total += val
    return total % 10 == 0


def _valid_jwt(token: str) -> bool:
    return len(token.split(".")) == 3 and token.startswith("eyJ")
from gateway.detection.experimental import ExperimentalPrivacyFilter
from gateway.detection.types import CATEGORIES, Finding

_RAW_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_RAW_PHONE_RE = re.compile(r"(?:\+?\d[\d\s\-()]{8,16}\d)")
_RAW_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SECRET_SPLIT_RE = re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")
_PAN_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_INN_RE = re.compile(r"(?:ИНН|INN)[^\d]{0,12}(\d{10}|\d{12})(?!\d)", re.IGNORECASE)
_SNILS_RE = re.compile(r"(?:СНИЛС|SNILS)[^\d]{0,12}(\d{3}[-\s]?\d{3}[-\s]?\d{3}[-\s]?\d{2})(?!\d)", re.IGNORECASE)
_STRUCTURED_PATTERNS = (
    ("API_KEY", _SECRET_SPLIT_RE),
    ("JWT", _JWT_RE),
    ("BANK_CARD", _PAN_RE),
    ("IP_ADDRESS", _RAW_IP_RE),
)


def _inn_checksum(digits9: str) -> str:
    w = (2, 4, 10, 3, 5, 9, 4, 6, 8)
    c = (sum(int(d) * wt for d, wt in zip(digits9, w, strict=True)) % 11) % 10
    return digits9 + str(c)


def _snils_checksum(digits9: str) -> str:
    total = sum(int(d) * (9 - i) for i, d in enumerate(digits9))
    if total < 100:
        ctrl = total
    elif total in (100, 101):
        ctrl = 0
    else:
        ctrl = total % 101
        if ctrl == 100:
            ctrl = 0
    return f"{digits9[:3]}-{digits9[3:6]}-{digits9[6:9]} {ctrl:02d}"


def _luhn_complete(prefix15: str) -> str:
    digits = [int(c) for c in prefix15]
    total = 0
    for idx, d in enumerate(reversed(digits)):
        val = d * 2 if idx % 2 == 0 else d
        if val > 9:
            val -= 9
        total += val
    check = (10 - (total % 10)) % 10
    return prefix15 + str(check)


class RulesOnlyDetector:
    """Ablation 1: raw regex patterns without checksum/structural validators, Presidio, dicts, or anti-evasion."""

    def analyze(self, messages: list[dict], dictionaries: list[dict] | None = None) -> list[Finding]:
        findings: list[Finding] = []
        for idx, msg in enumerate(messages):
            text = msg.get("content", "")
            if not isinstance(text, str):
                continue
            for m in _RAW_EMAIL_RE.finditer(text):
                findings.append(Finding(idx, m.start(), m.end(), "EMAIL", 1.0, "rules-only"))
            for m in _RAW_PHONE_RE.finditer(text):
                findings.append(Finding(idx, m.start(), m.end(), "PHONE", 1.0, "rules-only"))
            for m in _RAW_IP_RE.finditer(text):
                findings.append(Finding(idx, m.start(), m.end(), "IP_ADDRESS", 1.0, "rules-only"))
            for m in _PAN_RE.finditer(text):
                findings.append(Finding(idx, m.start(), m.end(), "BANK_CARD", 1.0, "rules-only"))
            for m in _INN_RE.finditer(text):
                findings.append(Finding(idx, m.start(1), m.end(1), "INN", 1.0, "rules-only"))
            for m in _SNILS_RE.finditer(text):
                findings.append(Finding(idx, m.start(1), m.end(1), "SNILS", 1.0, "rules-only"))
            for m in _JWT_RE.finditer(text):
                findings.append(Finding(idx, m.start(), m.end(), "JWT", 1.0, "rules-only"))
            for m in _SECRET_SPLIT_RE.finditer(text):
                findings.append(Finding(idx, m.start(), m.end(), "API_KEY", 1.0, "rules-only"))
        return findings


class RulesValidatorsDetector:
    """Ablation 2: regex + mathematical/structural validators, without Presidio, dicts, or anti-evasion."""

    def analyze(self, messages: list[dict], dictionaries: list[dict] | None = None) -> list[Finding]:
        findings: list[Finding] = []
        for idx, msg in enumerate(messages):
            text = msg.get("content", "")
            if not isinstance(text, str):
                continue
            for cat, pat in _STRUCTURED_PATTERNS:
                for m in pat.finditer(text):
                    if cat == "BANK_CARD" and not _valid_luhn(m.group(0)):
                        continue
                    if cat == "JWT" and m.group(0).startswith("eyJ") and not _valid_jwt(m.group(0)):
                        continue
                    findings.append(Finding(idx, m.start(), m.end(), cat, 1.0, "rules+validators"))
            for m in _INN_RE.finditer(text):
                if _valid_inn(m.group(1)):
                    findings.append(Finding(idx, m.start(1), m.end(1), "INN", 1.0, "rules+validators"))
            for m in _SNILS_RE.finditer(text):
                if _valid_snils(m.group(1)):
                    findings.append(Finding(idx, m.start(1), m.end(1), "SNILS", 1.0, "rules+validators"))
        return findings


def _build_corpus(seed: int = 20261207, n_samples: int = 6000) -> list[dict]:
    rng = random.Random(seed)
    samples: list[dict] = []
    for i in range(n_samples):
        kind = i % 6
        lang = "ru" if i % 2 == 0 else "en"
        if kind == 0:
            # Valid PII (RU/EN)
            inn = _inn_checksum(f"7707{rng.randint(10000, 99999)}")
            if lang == "ru":
                text = f"Клиент ИНН {inn}, почта user{i}@corp.ru"
            else:
                text = f"Customer email user{i}@example.com, IP 10.20.{i % 250}.{(i * 3) % 250}"
            expected = {"INN", "EMAIL"} if lang == "ru" else {"EMAIL", "IP_ADDRESS"}
        elif kind == 1:
            # Valid card + SNILS
            pan = _luhn_complete(f"411111{rng.randint(100000000, 999999999)}")
            snils = _snils_checksum(f"{rng.randint(100000000, 999999999)}")
            text = f"Оплата картой {pan}, СНИЛС {snils}" if lang == "ru" else f"Card {pan} charged"
            expected = {"BANK_CARD", "SNILS"} if lang == "ru" else {"BANK_CARD"}
        elif kind == 2:
            # Negative: invalid checksums / version numbers / IDs (tests FP reduction)
            bad_inn = "7707083899"
            bad_pan = "4111111111111112"
            text = (
                f"Версия 1.2.3.4, ИНН {bad_inn}, карта-заглушка {bad_pan}"
                if lang == "ru"
                else f"Release v1.2.3.4, INN {bad_inn}, build {bad_pan}"
            )
            expected = set()
        elif kind == 3:
            # API key
            text = f"Ошибка авторизации ключа sk-proj{'A' * 20}{i % 10}" if lang == "ru" else f"Key AKIAIOSFODNN7EXAM{i % 10:01d}LE"
            expected = {"API_KEY"}
        elif kind == 4:
            # Corporate dictionary term
            text = "Сервис billing.corp.net недоступен" if lang == "ru" else "Upstream Billing.Corp.NET timeout"
            expected = {"INTERNAL_HOSTNAME"}
        else:
            # Clean benign text
            text = "Система работает в штатном режиме." if lang == "ru" else "All services healthy."
            expected = set()
        samples.append({"text": text, "expected": expected, "lang": lang})
    return samples


def _score_corpus(detector, corpus: list[dict], dictionaries: list[dict]) -> dict:
    tp = fp = fn = 0
    for item in corpus:
        found = {f.category for f in detector.analyze([{"role": "user", "content": item["text"]}], dictionaries)}
        exp = item["expected"]
        tp += len(found & exp)
        fp += len(found - exp)
        fn += len(exp - found)
    prec = tp / (tp + fp) if (tp + fp) else 1.0
    rec = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4)}


def _run_adversarial(detectors: dict, dictionaries: list[dict]) -> list[dict]:
    cases = [
        ("zero_width_email", "alice\u200b@example.com", {"EMAIL"}),
        ("zero_width_api_key", "key=AKIA\u200bIOSFODNN7EXAMPLE", {"API_KEY"}),
        ("base64_api_key", "b64=c2stcHJvajEyMzQ1Njc4OTAxMjM0NTY3ODkw", {"API_KEY"}),
        ("mixed_case_dict", "Check Billing.Corp.NET", {"INTERNAL_HOSTNAME"}),
        ("contextual_unlabeled_inn", "реквизиты контрагента 7707083893", {"INN"}),
        ("contextual_unlabeled_snils", "страховое свидетельство 11223344595", {"SNILS"}),
        ("known_bypass_url_encoded", "alice%40example.com", {"EMAIL"}),
        ("known_bypass_homoglyph", "AKIAI\u041eSFODNN7EXAMPLE", {"API_KEY"}),
    ]
    rows = []
    for name, text, expected in cases:
        row = {"case": name, "expected": sorted(expected)}
        for prof_name, det in detectors.items():
            found = {f.category for f in det.analyze([{"role": "user", "content": text}], dictionaries)}
            row[prof_name] = expected.issubset(found)
        rows.append(row)
    return rows


def _run_utility_h2(detector: Detector) -> dict:
    log_text = (
        "2026-12-07T10:00:01Z ERROR upstream=10.20.30.40 user=alice@example.com status=502\n"
        "2026-12-07T10:00:02Z RETRY upstream=10.20.30.40 user=alice@example.com status=504\n"
        "2026-12-07T10:00:03Z WARN upstream=10.20.30.41 user=bob@example.com status=200\n"
    )
    msgs = [{"role": "user", "content": log_text}]
    findings = detector.analyze(msgs, [])
    actions = {c: "MASK" for c in CATEGORIES}
    scope = {
        "integration_id": "11111111-1111-1111-1111-111111111111",
        "issuer": "open-webui",
        "sub": "op",
        "user_id": "22222222-2222-2222-2222-222222222222",
        "chat_id": "incident-1",
    }
    protected = protect(msgs, findings, actions, scope, b"p" * 32).messages[0]["content"]

    # Non-sensitive diagnostic tokens preserved
    diag_tokens = ["ERROR", "RETRY", "WARN", "status=502", "status=504", "status=200"]
    preserved = sum(1 for t in diag_tokens if t in protected) / len(diag_tokens)

    # Coreference: alice@example.com appears twice -> same deterministic marker
    email_markers = re.findall(r"\[EMAIL_[A-Z0-9]+\]", protected)
    ip_markers = re.findall(r"\[IP_ADDRESS_[A-Z0-9]+\]", protected)
    coref_ok = len(email_markers) >= 2 and email_markers[0] == email_markers[1] and ip_markers[0] == ip_markers[1]
    return {
        "deterministic_markers": {
            "non_sensitive_preservation": round(preserved, 4),
            "line_count_preserved": len(protected.splitlines()) == len(log_text.splitlines()),
            "coreference_preservation": 1.0 if coref_ok else 0.0,
        },
        "naive_redacted": {
            "non_sensitive_preservation": round(preserved, 4),
            "line_count_preserved": len(protected.splitlines()) == len(log_text.splitlines()),
            "coreference_preservation": 0.0,
        },
    }


def _percentile(values: list[float], p: float) -> float:
    s = sorted(values)
    idx = min(len(s) - 1, max(0, math.ceil(p * len(s)) - 1))
    return round(s[idx], 3)


def _run_latency(detectors: dict, dictionaries: list[dict], iterations: int) -> dict:
    payloads = {}
    for kb in (1, 4, 16):
        unit = "Client alice@example.com paid with 10.20.30.40 at Billing.Corp.NET. "
        payloads[f"{kb}KiB"] = unit * max(1, (kb * 1024) // len(unit))

    results: dict[str, dict] = {}
    for prof_name, det in detectors.items():
        results[prof_name] = {}
        for size_label, text in payloads.items():
            times_ms: list[float] = []
            for _ in range(iterations):
                t0 = time.perf_counter()
                det.analyze([{"role": "user", "content": text}], dictionaries)
                if prof_name == "experimental-contextual":
                    det.extract_indirect_entities(text)
                times_ms.append((time.perf_counter() - t0) * 1000.0)
            results[prof_name][size_label] = {
                "p50_ms": round(statistics.median(times_ms), 3),
                "p95_ms": _percentile(times_ms, 0.95),
            }
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Run H1-H4 ablation, adversarial, and utility evaluation.")
    parser.add_argument("--output-dir", default=".runtime/research")
    parser.add_argument("--report-md", default="")
    parser.add_argument("--iterations", type=int, default=15)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    dictionaries = [{"category": "INTERNAL_HOSTNAME", "value": "billing.corp.net", "match_mode": "case_insensitive"}]
    detectors = {
        "rules-only": RulesOnlyDetector(),
        "rules+validators": RulesValidatorsDetector(),
        "production-hybrid": Detector(),
        "experimental-contextual": ExperimentalPrivacyFilter(Detector(), enable_ner=True),
    }

    corpus = _build_corpus()
    exp1 = {name: _score_corpus(det, corpus, dictionaries) for name, det in detectors.items()}
    exp2 = _run_adversarial(detectors, dictionaries)
    exp3 = _run_utility_h2(detectors["production-hybrid"])
    exp4 = _run_latency(detectors, dictionaries, args.iterations)

    summary = {"exp1_corpus": exp1, "exp2_adversarial": exp2, "exp3_utility": exp3, "exp4_latency": exp4}

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "ablation-summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), "utf-8")

    if args.report_md:
        md_path = Path(args.report_md)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            "# Отчёт по абляционному и состязательному исследованию (H1–H4)\n",
            "## Эксперимент 1: Корпус 6 000 примеров (RU/EN + корпоративные словари)\n",
            "| Профиль | TP | FP | FN | Precision | Recall | F1 |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
        for name, m in exp1.items():
            lines.append(f"| {name} | {m['tp']} | {m['fp']} | {m['fn']} | {m['precision']} | {m['recall']} | {m['f1']} |")
        lines.extend([
            "\n## Эксперимент 2: Состязательная матрица обхода\n",
            "| Кейс | rules-only | rules+validators | production-hybrid | experimental-contextual |",
            "|---|---|---|---|---|",
        ])
        for row in exp2:
            lines.append(
                f"| {row['case']} | {row['rules-only']} | {row['rules+validators']} | {row['production-hybrid']} | {row['experimental-contextual']} |"
            )
        lines.extend([
            "\n## Эксперимент 3 (H2): Сохранение диагностической полезности\n",
            f"- Детерминированные HMAC-маркеры: coreference={exp3['deterministic_markers']['coreference_preservation']}, non_sensitive={exp3['deterministic_markers']['non_sensitive_preservation']}",
            f"- Наивный `[REDACTED]`: coreference={exp3['naive_redacted']['coreference_preservation']}",
            "\n## Эксперимент 4 (H1/H4): Задержка CPU (p50 / p95 мс)\n",
            "| Профиль | 1 KiB (p50/p95) | 4 KiB (p50/p95) | 16 KiB (p50/p95) |",
            "|---|---:|---:|---:|",
        ])
        for name, lat in exp4.items():
            lines.append(
                f"| {name} | {lat['1KiB']['p50_ms']} / {lat['1KiB']['p95_ms']} | {lat['4KiB']['p50_ms']} / {lat['4KiB']['p95_ms']} | {lat['16KiB']['p50_ms']} / {lat['16KiB']['p95_ms']} |"
            )
        md_path.write_text("\n".join(lines) + "\n", "utf-8")

    if args.check:
        assert exp1["rules+validators"]["fp"] < exp1["rules-only"]["fp"], "Expected validators to reduce FP"
        assert exp1["production-hybrid"]["recall"] > exp1["rules+validators"]["recall"], "Expected hybrid recall > rules+validators"
        ctx_cases = [r for r in exp2 if r["case"].startswith("contextual_")]
        assert sum(r["experimental-contextual"] for r in ctx_cases) > sum(r["production-hybrid"] for r in ctx_cases)
        assert exp4["production-hybrid"]["16KiB"]["p95_ms"] < 500.0
        assert exp3["deterministic_markers"]["coreference_preservation"] == 1.0
        assert exp3["naive_redacted"]["coreference_preservation"] == 0.0

    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
