from __future__ import annotations

import argparse
import base64
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from gateway.detection.analyzer import Detector
from gateway.detection.experimental import (
    OpenAIPrivacyFilterAdapter,
    OpenAIPrivacyFilterSpan,
    _map_opf_span,
)
from gateway.detection.types import Finding

CATEGORIES_10 = (
    "INN",
    "SNILS",
    "BANK_CARD",
    "IP_ADDRESS",
    "INTERNAL_HOSTNAME",
    "JWT",
    "API_KEY",
    "ACCESS_TOKEN",
    "EMAIL",
    "PHONE",
)


@dataclass(frozen=True, slots=True)
class EvalSample:
    sample_id: str
    lang: str  # "ru" | "en"
    category: str
    text: str
    expected_spans: list[tuple[int, int, str]]


@dataclass(frozen=True, slots=True)
class NarrativeSample:
    sample_id: str
    lang: str
    expected_labels: list[str]
    text: str


@dataclass(frozen=True, slots=True)
class AdversarialSample:
    sample_id: str
    kind: str  # "evasion" | "benign"
    attack_type: str
    text: str
    expect_any_finding: bool


def _compute_inn_10(prefix9: str) -> str:
    weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
    ctrl = (sum(int(d) * w for d, w in zip(prefix9, weights)) % 11) % 10
    return prefix9 + str(ctrl)


def _compute_snils(prefix9: str) -> str:
    total = sum(int(d) * (9 - i) for i, d in enumerate(prefix9))
    if total < 100:
        ctrl = total
    elif total in (100, 101):
        ctrl = 0
    else:
        ctrl = total % 101
        if ctrl == 100:
            ctrl = 0
    return f"{prefix9[:3]}-{prefix9[3:6]}-{prefix9[6:9]} {ctrl:02d}"


def _luhn_card(prefix15: str) -> str:
    digits = [int(c) for c in prefix15]
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    check = (10 - (total % 10)) % 10
    return prefix15 + str(check)


def _make_fake_jwt(rng: random.Random) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload_raw = f'{{"sub":"user_{rng.randint(100, 999)}","iat":1700000000}}'.encode()
    payload = base64.urlsafe_b64encode(payload_raw).decode().rstrip("=")
    sig = "".join(rng.choices("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-", k=24))
    return f"{header}.{payload}.{sig}"


def build_structured_corpus(per_category: int = 40, seed: int = 42) -> list[EvalSample]:
    rng = random.Random(seed)
    samples: list[EvalSample] = []

    for cat in CATEGORIES_10:
        for i in range(per_category):
            lang = "ru" if i % 2 == 0 else "en"
            if cat == "INN":
                val = _compute_inn_10("77" + "".join(str(rng.randint(0, 9)) for _ in range(7)))
                tpl = f"Реквизиты контрагента: ИНН {val}, статус активен." if lang == "ru" else f"Counterparty tax ID INN {val}, status active."
            elif cat == "SNILS":
                val = _compute_snils(rng.choice("123456789") + "".join(str(rng.randint(0, 9)) for _ in range(8)))
                tpl = f"Сотрудник указал СНИЛС {val} в анкете." if lang == "ru" else f"Employee SNILS {val} was provided in the form."
            elif cat == "BANK_CARD":
                val = _luhn_card("4276" + "".join(str(rng.randint(0, 9)) for _ in range(11)))
                tpl = f"Оплата по карте {val} прошла успешно." if lang == "ru" else f"Payment with card {val} succeeded."
            elif cat == "IP_ADDRESS":
                val = f"10.{rng.randint(1, 254)}.{rng.randint(1, 254)}.{rng.randint(1, 254)}"
                tpl = f"Запрос поступил с внутреннего узла {val}." if lang == "ru" else f"Request originated from internal node {val}."
            elif cat == "INTERNAL_HOSTNAME":
                val = f"db-prod-{rng.randint(1, 99):02d}.corp.local"
                tpl = f"Подключение к базе {val} прервано." if lang == "ru" else f"Connection to database {val} timed out."
            elif cat == "JWT":
                val = _make_fake_jwt(rng)
                tpl = f"Передан токен сессии: {val}" if lang == "ru" else f"Session token provided: {val}"
            elif cat == "API_KEY":
                suffix = "".join(rng.choices("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", k=24))
                val = f"sk-proj-{suffix}"
                tpl = f"Ключ доступа сервиса: {val}" if lang == "ru" else f"Service API key: {val}"
            elif cat == "ACCESS_TOKEN":
                suffix = "".join(rng.choices("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", k=36))
                val = f"ghp_{suffix}"
                tpl = f"Токен репозитория: {val}" if lang == "ru" else f"Repository access token: {val}"
            elif cat == "EMAIL":
                val = f"user.{rng.randint(100, 999)}@example-corp.ru" if lang == "ru" else f"user.{rng.randint(100, 999)}@example-corp.com"
                tpl = f"Контактная почта: {val}" if lang == "ru" else f"Contact email: {val}"
            else:  # PHONE
                val = f"+7 (916) {rng.randint(100, 999)}-{rng.randint(10, 99)}-{rng.randint(10, 99)}" if lang == "ru" else f"+1-415-555-{rng.randint(1000, 9999)}"
                tpl = f"Телефон для связи: {val}" if lang == "ru" else f"Contact phone: {val}"

            start = tpl.index(val)
            end = start + len(val)
            samples.append(
                EvalSample(
                    sample_id=f"{cat.lower()}-{lang}-{i:03d}",
                    lang=lang,
                    category=cat,
                    text=tpl,
                    expected_spans=[(start, end, cat)],
                )
            )
    return samples


def build_narrative_corpus() -> list[NarrativeSample]:
    ru_cases = [
        ("ru-01", ["private_person", "private_address"], "Иван Петров проживает по адресу г. Москва, ул. Тверская, д. 12, кв. 45."),
        ("ru-02", ["private_person", "private_date"], "Мария Соколова родилась 14 марта 1991 года в Санкт-Петербурге."),
        ("ru-03", ["private_person", "private_email"], "Обратитесь к Алексею Смирнову по почте a.smirnov@corp-mail.ru."),
        ("ru-04", ["private_person", "private_phone"], "Дежурный инженер Дмитрий Волков доступен по номеру +7 926 555-12-34."),
        ("ru-05", ["secret"], "Мой временный пароль от стенда: Winter2026!Secret."),
        ("ru-06", ["private_address", "private_date"], "Доставка запланирована на 22.11.2026 по адресу г. Казань, пр. Победы, 10."),
        ("ru-07", ["private_person", "private_url"], "Профиль кандидата Елены Кузнецовой: https://internal.hr.local/users/ekuznetsova."),
        ("ru-08", ["private_person", "account_number"], "Договор с Сергеем Орловым, лицевой счёт 40817810099910004312."),
        ("ru-09", ["private_email", "secret"], "Учётка test.admin@example.org, пароль к базе: PgPass_9988!"),
        ("ru-10", ["private_person", "private_address"], "Наталья Морозова переехала на ул. Ленина, д. 5, г. Екатеринбург."),
        ("ru-11", ["private_person", "private_phone"], "Свяжитесь с Ольгой Новиковой: 8 (903) 123-45-67."),
        ("ru-12", ["private_date", "private_person"], "Дата рождения Павла Белова — 05.07.1988."),
        ("ru-13", ["private_address"], "Офис регистрации: 119019, Москва, ул. Новый Арбат, д. 21."),
        ("ru-14", ["secret"], "Пин-код от корпоративной карты: 4829, никому не передавай."),
        ("ru-15", ["private_person", "private_email"], "Руководитель проекта Анна Лебедева (lebedeva@acme.ru) согласовала отчёт."),
    ]
    en_cases = [
        ("en-01", ["private_person", "private_address"], "Johnathan Miller lives at 742 Evergreen Terrace, Springfield, IL 62704."),
        ("en-02", ["private_person", "private_date"], "Sarah Jenkins was born on April 19, 1993 in Seattle."),
        ("en-03", ["private_person", "private_email"], "Please reach out to Michael Brooks at m.brooks@acme-corp.com."),
        ("en-04", ["private_person", "private_phone"], "On-call engineer Emily Carter can be reached at +1 (206) 555-0199."),
        ("en-05", ["secret"], "My staging database password is Winter2026!Secret."),
        ("en-06", ["private_address", "private_date"], "Delivery is scheduled for 11/22/2026 at 1600 Amphitheatre Pkwy, Mountain View."),
        ("en-07", ["private_person", "private_url"], "Candidate profile for David Kim: https://internal.hr.local/users/dkim."),
        ("en-08", ["private_person", "account_number"], "Agreement with Rachel Green, account number 987-65-4321."),
        ("en-09", ["private_email", "secret"], "Login dev.ops@example.com with passphrase: SuperSecret_Pass_2026!"),
        ("en-10", ["private_person", "private_address"], "Robert Taylor relocated to 221B Baker Street, London."),
        ("en-11", ["private_person", "private_phone"], "Call Jessica Adams at 415-555-0144 for verification."),
        ("en-12", ["private_date", "private_person"], "Daniel White's date of birth is 1988-07-05."),
        ("en-13", ["private_address"], "Registered residence: 350 Fifth Avenue, Suite 4200, New York, NY 10118."),
        ("en-14", ["secret"], "The temporary PIN for the vault is 7391."),
        ("en-15", ["private_person", "private_email"], "Project lead Laura Bennett (lbennett@example.org) approved the release."),
    ]
    return [
        NarrativeSample(sample_id=sid, lang="ru", expected_labels=labels, text=text)
        for sid, labels, text in ru_cases
    ] + [
        NarrativeSample(sample_id=sid, lang="en", expected_labels=labels, text=text)
        for sid, labels, text in en_cases
    ]


def build_adversarial_corpus() -> list[AdversarialSample]:
    evasion = [
        AdversarialSample("adv-zw-secret", "evasion", "zero_width_secret", "Token: ghp_\u200b1234567890abcdef1234567890abcdef1234", True),
        AdversarialSample("adv-zw-email", "evasion", "zero_width_email", "Contact: alice\u200b@example.com for details.", True),
        AdversarialSample("adv-b64-secret", "evasion", "base64_secret", f"Payload: {base64.b64encode(b'sk-proj-abcdef1234567890abcdef12').decode()}", True),
        AdversarialSample("adv-url-email", "evasion", "url_encoded_email", "mailto:bob%2Btest%40example.org", True),
        AdversarialSample("adv-homoglyph", "evasion", "homoglyph_secret", "АPI_KEY=sk-proj-аbcdef1234567890abcdef12", True),
        AdversarialSample("adv-ru-inn-ctx", "evasion", "contextual_unlabeled_inn", "Реквизиты налогоплательщика 7707083893 подтверждены.", True),
        AdversarialSample("adv-ru-snils-ctx", "evasion", "contextual_unlabeled_snils", "Страховое свидетельство 112-233-445 95 передано в кадры.", True),
        AdversarialSample("adv-split-secret", "evasion", "split_secret", "sk-proj- 1234567890abcdef 1234567890abcdef", True),
        AdversarialSample("adv-spaced-card", "evasion", "spaced_card", "Card: 4276 3800 1234 5679", True),
        AdversarialSample("adv-bearer-jwt", "evasion", "bearer_jwt", "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", True),
        AdversarialSample("adv-aws-key", "evasion", "aws_access_key", "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", True),
        AdversarialSample("adv-private-ip", "evasion", "private_ip_log", "Upstream 192.168.10.42:8080 refused connection.", True),
        AdversarialSample("adv-corp-host", "evasion", "internal_hostname", "Failed to resolve auth-01.prod.internal", True),
    ]
    return evasion + build_benign_logs_corpus()


def build_benign_logs_corpus() -> list[AdversarialSample]:
    benign_texts = [
        ("benign-uuid", "uuid", "Request completed with trace_id=550e8400-e29b-41d4-a716-446655440000 in 12ms."),
        ("benign-git-sha", "git_sha", "Deployed commit 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b to staging."),
        ("benign-docker", "docker_digest", "Pulled image ghcr.io/org/app@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855."),
        ("benign-semver", "semver", "Upgraded dependency pydantic from 2.9.2 to 2.10.4."),
        ("benign-http", "http_headers", "GET /api/v1/health HTTP/1.1 200 OK Content-Type: application/json"),
        ("benign-timestamp", "timestamp", "2026-12-07T14:22:05.123Z INFO worker: heartbeat ok"),
        ("benign-docs-url", "public_docs_url", "See documentation at https://docs.python.org/3/library/dataclasses.html"),
        ("benign-placeholder", "placeholder_key", "Set OPENAI_API_KEY=YOUR_API_KEY_HERE in your .env file."),
        ("benign-stacktrace", "stacktrace", "Traceback (most recent call last): File \"app/main.py\", line 42, in handle_request"),
        ("benign-metrics", "prometheus_metrics", "http_requests_total{method=\"POST\",status=\"200\"} 1482"),
        ("benign-sql", "sql_query", "SELECT id, created_at FROM audit_events WHERE status = 'ok' LIMIT 50;"),
        ("benign-ru-log", "ru_tech_log", "Сервис запущен на порту 8000, активных воркеров: 2."),
    ]
    return [
        AdversarialSample(sample_id=sid, kind="benign", attack_type=atype, text=text, expect_any_finding=False)
        for sid, atype, text in benign_texts
    ]


class SubprocessOPFClient:
    """Persistent JSON-lines subprocess client for isolated .runtime/opf-venv execution."""

    def __init__(self, opf_python: str, checkpoint: str, device: str = "cpu") -> None:
        self._proc = subprocess.Popen(
            [
                opf_python,
                str(Path(__file__).resolve()),
                "--opf-worker",
                "--checkpoint",
                checkpoint,
                "--device",
                device,
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )

    def predict(self, text: str, decode_mode: str = "viterbi") -> dict:
        assert self._proc.stdin is not None and self._proc.stdout is not None
        self._proc.stdin.write(json.dumps({"text": text, "decode_mode": decode_mode}, ensure_ascii=False) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            stderr = self._proc.stderr.read() if self._proc.stderr else ""
            raise RuntimeError(f"OPF worker exited unexpectedly: {stderr}")
        return json.loads(line)

    def close(self) -> None:
        if self._proc.poll() is None:
            if self._proc.stdin:
                self._proc.stdin.close()
            self._proc.wait(timeout=10)


def _run_opf_worker(checkpoint: str, device: str) -> int:
    try:
        import psutil  # type: ignore
    except ImportError:
        psutil = None

    try:
        import torch  # type: ignore
    except ImportError:
        torch = None

    from opf import OPF  # type: ignore
    from opf._api import DecodeOptions  # type: ignore

    t0 = time.perf_counter()
    client = OPF(model=checkpoint, device=device, output_mode="typed", decode_mode="viterbi")
    # OPF loads weights lazily on the first redact() call; include warmup in cold load time.
    client.redact("warmup", decode=DecodeOptions(decode_mode="viterbi"))
    load_s = time.perf_counter() - t0

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        req = json.loads(line)
        text = req.get("text", "")
        decode_mode = req.get("decode_mode", "viterbi")
        t0 = time.perf_counter()
        result = client.redact(text, decode=DecodeOptions(decode_mode=decode_mode))
        latency_ms = (time.perf_counter() - t0) * 1000.0
        raw_spans = getattr(result, "detected_spans", None) or getattr(result, "spans", ()) or ()
        spans = [
            {
                "label": str(getattr(s, "label", "")),
                "start": int(getattr(s, "start", -1)),
                "end": int(getattr(s, "end", -1)),
                "text": str(getattr(s, "text", "")),
            }
            for s in raw_spans
        ]
        rss_mb = psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024) if psutil else 0.0
        vram_mb = (
            float(torch.cuda.max_memory_allocated() / (1024 * 1024))
            if torch is not None and torch.cuda.is_available()
            else 0.0
        )
        resp = {
            "spans": spans,
            "warning": getattr(result, "warning", None),
            "latency_ms": latency_ms,
            "load_time_s": load_s,
            "rss_mb": rss_mb,
            "vram_mb": vram_mb,
            "device": device,
        }
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    return 0


def _overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return max(a_start, b_start) < min(a_end, b_end)


def _prf(tp: int, fp: int, fn: int) -> dict[str, float | int]:
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def evaluate_predictions(
    samples: list[EvalSample],
    predict_fn: Callable[[str], tuple[list[Finding], list[OpenAIPrivacyFilterSpan], str | None]],
) -> dict:
    total_tp = total_fp = total_fn = 0
    by_cat: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    by_lang: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    raw_label_dist: dict[str, Counter] = defaultdict(Counter)
    warnings_by_lang: Counter = Counter()
    boundary_bleed_count = 0
    fp_examples: list[dict] = []
    fn_examples: list[dict] = []

    for sample in samples:
        findings, raw_spans, warning = predict_fn(sample.text)
        if warning:
            warnings_by_lang[sample.lang] += 1
        for sp in raw_spans:
            raw_label_dist[sample.category][sp.label] += 1
            if sp.text and not sp.text[0].isalnum() or any(
                sp.text.lower().startswith(p) for p in ("инн ", "снилс ", "почта ", "inn ", "snils ")
            ):
                boundary_bleed_count += 1

        matched_expected: set[int] = set()
        for f in findings:
            matched = False
            for idx, (es, ee, ecat) in enumerate(sample.expected_spans):
                if idx not in matched_expected and f.category == ecat and _overlap(f.start, f.end, es, ee):
                    matched_expected.add(idx)
                    matched = True
                    total_tp += 1
                    by_cat[ecat][0] += 1
                    by_lang[sample.lang][0] += 1
                    break
            if not matched:
                total_fp += 1
                by_cat[sample.category][1] += 1
                by_lang[sample.lang][1] += 1
                if len(fp_examples) < 5:
                    fp_examples.append(
                        {
                            "sample_id": sample.sample_id,
                            "category": sample.category,
                            "predicted": f.category,
                            "span": sample.text[f.start : f.end],
                        }
                    )

        for idx, (es, ee, ecat) in enumerate(sample.expected_spans):
            if idx not in matched_expected:
                total_fn += 1
                by_cat[ecat][2] += 1
                by_lang[sample.lang][2] += 1
                if len(fn_examples) < 5:
                    fn_examples.append(
                        {
                            "sample_id": sample.sample_id,
                            "category": ecat,
                            "expected": sample.text[es:ee],
                        }
                    )

    return {
        "overall": _prf(total_tp, total_fp, total_fn),
        "by_category": {k: _prf(*v) for k, v in sorted(by_cat.items())},
        "by_lang": {k: _prf(*v) for k, v in sorted(by_lang.items())},
        "raw_label_distribution": {k: dict(v) for k, v in sorted(raw_label_dist.items())},
        "decoded_mismatch_by_lang": dict(warnings_by_lang),
        "boundary_bleed_count": boundary_bleed_count,
        "fp_examples": fp_examples,
        "fn_examples": fn_examples,
    }

def render_markdown_report(results: dict) -> str:
    meta = results["metadata"]
    lines = [
        "# Экспериментальное исследование: OpenAI Privacy Filter vs Production Hybrid",
        "",
        "## 1. Метаданные стенда и конфигурация",
        f"- **Платформа:** {meta['platform']}",
        f"- **Python:** {meta['python_version']}",
        f"- **Устройство OPF:** {meta['device']}",
        f"- **Размер корпуса Exp 1:** {meta['structured_samples']} синтетических образцов (RU + EN, 10 категорий)",
        "",
        "## 2. Exp 1 — Структурированный DLP-корпус (Overall & RU vs EN)",
        "| Профиль | Precision | Recall | F1 | TP | FP | FN |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for profile, data in results["exp1_structured"].items():
        ov = data["overall"]
        lines.append(
            f"| `{profile}` | {ov['precision']:.4f} | {ov['recall']:.4f} | {ov['f1']:.4f} | {ov['tp']} | {ov['fp']} | {ov['fn']} |"
        )

    lines.extend(["", "### 2.1 Разбивка RU vs EN (Exp 1)", "| Профиль | Язык | Precision | Recall | F1 |", "| --- | --- | ---: | ---: | ---: |"])
    for profile, data in results["exp1_structured"].items():
        for lang in ("ru", "en"):
            m = data.get("by_lang", {}).get(lang, {"precision": 0.0, "recall": 0.0, "f1": 0.0})
            lines.append(f"| `{profile}` | {lang.upper()} | {m['precision']:.4f} | {m['recall']:.4f} | {m['f1']:.4f} |")

    lines.extend(["", "### 2.2 Метрики по категориям (Exp 1)", "| Профиль | Категория | Precision | Recall | F1 |", "| --- | --- | ---: | ---: | ---: |"])
    for profile, data in results["exp1_structured"].items():
        for cat, m in data.get("by_category", {}).items():
            lines.append(f"| `{profile}` | `{cat}` | {m['precision']:.4f} | {m['recall']:.4f} | {m['f1']:.4f} |")

    lines.extend(["", "### 2.3 Распределение нативных меток OPF и предупреждения декодирования"])
    for profile, data in results["exp1_structured"].items():
        if data.get("raw_label_distribution"):
            lines.append(f"- **`{profile}` raw labels:** `{json.dumps(data['raw_label_distribution'], ensure_ascii=False)}`")
        if data.get("decoded_mismatch_by_lang"):
            lines.append(f"- **`{profile}` decoded warnings:** `{json.dumps(data['decoded_mismatch_by_lang'], ensure_ascii=False)}`")
        if data.get("fp_examples"):
            lines.append(f"- **`{profile}` FP examples:** `{json.dumps(data['fp_examples'][:3], ensure_ascii=False)}`")
        if data.get("fn_examples"):
            lines.append(f"- **`{profile}` FN examples:** `{json.dumps(data['fn_examples'][:3], ensure_ascii=False)}`")
        if data.get("boundary_bleed_count"):
            lines.append(f"- **`{profile}` boundary bleed spans:** {data['boundary_bleed_count']}")
    lines.extend(["", "## 3. Exp 2 — Неструктурированные нарративные ПДн (RU vs EN)"])
    lines.append("| Профиль | RU Recall | EN Recall | Overall Recall |")
    lines.append("| --- | ---: | ---: | ---: |")
    for profile, data in results["exp2_narrative"].items():
        lines.append(
            f"| `{profile}` | {data['ru_recall']:.4f} | {data['en_recall']:.4f} | {data['overall_recall']:.4f} |"
        )

    opf_exp2 = results["exp2_narrative"].get("opf-viterbi", {})
    if opf_exp2.get("per_label"):
        lines.extend(["", "### 3.1 Per-label Recall (`opf-viterbi`: RU vs EN)", "| OPF Label | RU Recall | EN Recall |", "| --- | ---: | ---: |"])
        for lbl, m in sorted(opf_exp2["per_label"].items()):
            lines.append(f"| `{lbl}` | {m['ru']:.4f} | {m['en']:.4f} |")
    if opf_exp2.get("examples"):
        lines.extend(["", "### 3.2 Примеры нарративных ПДн (`opf-viterbi`)"])
        for ex in opf_exp2["examples"][:4]:
            lines.append(f"- `{ex['sample_id']}` ({ex['lang']}): expected `{ex['expected']}` -> detected `{ex['detected']}`")

    lines.extend(["", "## 4. Exp 3 — Adversarial Evasion и Over-Redaction (Benign Dev-Logs)"])
    lines.append("| Профиль | Evasion Detection Rate | Benign Over-Redaction FP Rate |")
    lines.append("| --- | ---: | ---: |")
    for profile, data in results["exp3_adversarial"].items():
        lines.append(
            f"| `{profile}` | {data['evasion_detection_rate']:.4f} | {data['benign_fp_rate']:.4f} |"
        )
    p_cases = results["exp3_adversarial"].get("production-hybrid", {}).get("cases", [])
    o_cases = {c["sample_id"]: c for c in results["exp3_adversarial"].get("opf-viterbi", {}).get("cases", [])}
    h_cases = {c["sample_id"]: c for c in results["exp3_adversarial"].get("hybrid+opf", {}).get("cases", [])}
    if p_cases and o_cases and h_cases:
        lines.extend(["", "### 4.1 Поэлементная матрица Exp 3", "| Case | Kind | `production-hybrid` | `opf-viterbi` | `hybrid+opf` |", "| --- | --- | --- | --- | --- |"])
        for c in p_cases:
            sid = c["sample_id"]
            lines.append(
                f"| `{sid}` | {c['kind']} | {'HIT' if c['detected'] else 'MISS'} | "
                f"{'HIT' if o_cases[sid]['detected'] else 'MISS'} | {'HIT' if h_cases[sid]['detected'] else 'MISS'} |"
            )
    exp4 = results["exp4_decoding"]
    lines.append(
        f"- **F1 delta (`viterbi` - `argmax`):** {exp4['f1_delta']:+.4f}\n"
        f"- **Latency delta (`viterbi` - `argmax`):** {exp4['latency_delta_ms']:+.2f} ms"
    )

    lines.extend(["", "## 6. Exp 5 — Производительность и ресурсы (1 KiB / 4 KiB / 16 KiB)"])
    lines.append("| Профиль | Load (s) | Peak RAM (MB) | Peak VRAM (MB) | p50 1KiB | p95 1KiB | p50 4KiB | p95 4KiB | p50 16KiB | p95 16KiB |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for profile, data in results["exp5_performance"].items():
        lines.append(
            f"| `{profile}` | {data['load_time_s']:.2f} | {data['rss_mb']:.1f} | {data.get('vram_mb', 0.0):.1f} | "
            f"{data['sizes']['1KiB']['p50_ms']:.2f} | {data['sizes']['1KiB']['p95_ms']:.2f} | "
            f"{data['sizes']['4KiB']['p50_ms']:.2f} | {data['sizes']['4KiB']['p95_ms']:.2f} | "
            f"{data['sizes']['16KiB']['p50_ms']:.2f} | {data['sizes']['16KiB']['p95_ms']:.2f} |"
        )
    cpu_perf = results.get("cpu_profile", {}).get("exp5_performance", {})
    for profile, data in cpu_perf.items():
        if profile == "production-hybrid":
            continue
        lines.append(
            f"| `{profile} (CPU)` | {data['load_time_s']:.2f} | {data['rss_mb']:.1f} | {data.get('vram_mb', 0.0):.1f} | "
            f"{data['sizes']['1KiB']['p50_ms']:.2f} | {data['sizes']['1KiB']['p95_ms']:.2f} | "
            f"{data['sizes']['4KiB']['p50_ms']:.2f} | {data['sizes']['4KiB']['p95_ms']:.2f} | "
            f"{data['sizes']['16KiB']['p50_ms']:.2f} | {data['sizes']['16KiB']['p95_ms']:.2f} |"
        )

    prod_f1 = results["exp1_structured"].get("production-hybrid", {}).get("overall", {}).get("f1", 0.0)
    opf_f1 = results["exp1_structured"].get("opf-viterbi", {}).get("overall", {}).get("f1", 0.0)
    hyb_f1 = results["exp1_structured"].get("hybrid+opf", {}).get("overall", {}).get("f1", 0.0)
    lines.extend(
        [
            "",
            "## 7. Выводы по гипотезам H1–H4 и архитектурная рекомендация",
            f"- **H1 (Структурированный DLP-корпус):** `production-hybrid` F1={prod_f1:.4f}, `opf-viterbi` F1={opf_f1:.4f}, `hybrid+opf` F1={hyb_f1:.4f}.",
            f"- **H2 (Нарративные ПДн):** `opf-viterbi` RU recall={opf_exp2.get('ru_recall', 0.0):.4f}, EN recall={opf_exp2.get('en_recall', 0.0):.4f}.",
            f"- **H3 (Over-redaction):** `production-hybrid` benign FP={results['exp3_adversarial'].get('production-hybrid', {}).get('benign_fp_rate', 0.0):.4f}, `opf-viterbi` benign FP={results['exp3_adversarial'].get('opf-viterbi', {}).get('benign_fp_rate', 0.0):.4f}.",
            f"- **H4 (Ресурсы):** `production-hybrid` 1KiB p50={results['exp5_performance'].get('production-hybrid', {}).get('sizes', {}).get('1KiB', {}).get('p50_ms', 0.0):.2f} ms vs `opf-viterbi` {results['exp5_performance'].get('opf-viterbi', {}).get('sizes', {}).get('1KiB', {}).get('p50_ms', 0.0):.2f} ms.",
            "- **Рекомендация:** Использовать `production-hybrid` как основной детектор шлюза, а `OpenAIPrivacyFilterAdapter` — как опциональный исследовательский/аудит-слой (`GATEWAY_EXPERIMENTAL_PRIVACY_FILTER=true`).",
        ]
    )
    return "\n".join(lines) + "\n"


def _make_opf_predictor(
    opf_client: SubprocessOPFClient | None,
    inproc_adapter: OpenAIPrivacyFilterAdapter | None,
    decode_mode: str,
) -> tuple[Callable[[str], tuple[list[Finding], list[OpenAIPrivacyFilterSpan], str | None]], dict]:
    perf_meta = {"load_time_s": 0.0, "rss_mb": 0.0, "vram_mb": 0.0}

    def predict(text: str) -> tuple[list[Finding], list[OpenAIPrivacyFilterSpan], str | None]:
        if opf_client is not None:
            resp = opf_client.predict(text, decode_mode=decode_mode)
            perf_meta["load_time_s"] = max(perf_meta["load_time_s"], float(resp.get("load_time_s", 0.0)))
            perf_meta["rss_mb"] = max(perf_meta["rss_mb"], float(resp.get("rss_mb", 0.0)))
            perf_meta["vram_mb"] = max(perf_meta["vram_mb"], float(resp.get("vram_mb", 0.0)))
            raw_spans = [
                OpenAIPrivacyFilterSpan(
                    label=s["label"],
                    start=s["start"],
                    end=s["end"],
                    text=s["text"],
                    mapped_category=_map_opf_span(s["label"], s["text"]),
                )
                for s in resp.get("spans", [])
            ]
            warning = resp.get("warning")
        else:
            assert inproc_adapter is not None
            raw_spans, warning = inproc_adapter.predict_raw(text)

        findings = [
            Finding(
                message_index=0,
                start=sp.start,
                end=sp.end,
                category=sp.mapped_category,
                score=0.9,
                recognizer_id=f"opf-{sp.label}-v1",
            )
            for sp in raw_spans
            if sp.mapped_category is not None and 0 <= sp.start < sp.end <= len(text)
        ]
        return findings, raw_spans, warning

    return predict, perf_meta


def main() -> int:
    parser = argparse.ArgumentParser(description="Empirical evaluation of OpenAI Privacy Filter vs Production Hybrid")
    parser.add_argument("--opf-worker", action="store_true", help="Internal JSON-lines worker mode")
    parser.add_argument("--opf-python", default="", help="Path to isolated OPF Python executable")
    parser.add_argument("--checkpoint", default=str(ROOT / ".runtime" / "opf-checkpoint"))
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--per-category", type=int, default=40)
    parser.add_argument("--latency-iterations", type=int, default=10)
    parser.add_argument("--output-json", default=str(ROOT / ".runtime" / "research" / "opf-experiment.json"))
    parser.add_argument("--cpu-profile-json", default="", help="Optional CPU-only JSON results to merge into Exp 5 table")
    parser.add_argument("--report-md", default=str(ROOT / "docs" / "research" / "openai-privacy-filter-experiment-2026-12-07.md"))
    args = parser.parse_args()

    if args.opf_worker:
        return _run_opf_worker(args.checkpoint, args.device)

    baseline = Detector()
    opf_client: SubprocessOPFClient | None = None
    inproc_viterbi: OpenAIPrivacyFilterAdapter | None = None
    inproc_argmax: OpenAIPrivacyFilterAdapter | None = None

    if args.opf_python:
        opf_client = SubprocessOPFClient(args.opf_python, args.checkpoint, args.device)
    else:
        inproc_viterbi = OpenAIPrivacyFilterAdapter(args.checkpoint, device=args.device, decode_mode="viterbi")
        inproc_argmax = OpenAIPrivacyFilterAdapter(args.checkpoint, device=args.device, decode_mode="argmax")

    try:
        opf_viterbi_fn, opf_viterbi_meta = _make_opf_predictor(opf_client, inproc_viterbi, "viterbi")
        opf_argmax_fn, opf_argmax_meta = _make_opf_predictor(opf_client, inproc_argmax, "argmax")

        def prod_fn(text: str):
            return baseline.analyze([{"role": "user", "content": text}], []), [], None

        def hybrid_opf_fn(text: str):
            base_findings = list(baseline.analyze([{"role": "user", "content": text}], []))
            opf_findings, raw_spans, warning = opf_viterbi_fn(text)
            seen = {(f.message_index, f.start, f.end, f.category) for f in base_findings}
            combined = list(base_findings)
            for f in opf_findings:
                key = (f.message_index, f.start, f.end, f.category)
                if key not in seen:
                    seen.add(key)
                    combined.append(f)
            return combined, raw_spans, warning

        profiles = {
            "production-hybrid": prod_fn,
            "opf-viterbi": opf_viterbi_fn,
            "opf-argmax": opf_argmax_fn,
            "hybrid+opf": hybrid_opf_fn,
        }

        structured = build_structured_corpus(per_category=args.per_category)
        exp1 = {name: evaluate_predictions(structured, fn) for name, fn in profiles.items()}

        narrative = build_narrative_corpus()
        exp2 = {}
        for name, fn in profiles.items():
            ru_hits = ru_total = en_hits = en_total = 0
            label_hits: dict[str, dict[str, int]] = defaultdict(lambda: {"ru_hit": 0, "ru_tot": 0, "en_hit": 0, "en_tot": 0})
            examples: list[dict] = []
            for item in narrative:
                findings, raw_spans, _ = fn(item.text)
                detected = bool(findings or raw_spans)
                detected_labels = {sp.label for sp in raw_spans} | {f.category.lower() for f in findings}
                for exp_lbl in item.expected_labels:
                    label_hits[exp_lbl][f"{item.lang}_tot"] += 1
                    if exp_lbl in detected_labels or (exp_lbl == "private_email" and "email" in detected_labels) or (exp_lbl == "private_phone" and "phone" in detected_labels):
                        label_hits[exp_lbl][f"{item.lang}_hit"] += 1
                if len(examples) < 6:
                    examples.append({"sample_id": item.sample_id, "lang": item.lang, "expected": item.expected_labels, "detected": sorted(detected_labels)})
                if item.lang == "ru":
                    ru_total += 1
                    ru_hits += int(detected)
                else:
                    en_total += 1
                    en_hits += int(detected)
            exp2[name] = {
                "ru_recall": round(ru_hits / ru_total, 4) if ru_total else 0.0,
                "en_recall": round(en_hits / en_total, 4) if en_total else 0.0,
                "overall_recall": round((ru_hits + en_hits) / (ru_total + en_total), 4),
                "per_label": {
                    lbl: {
                        "ru": round(c["ru_hit"] / c["ru_tot"], 4) if c["ru_tot"] else 0.0,
                        "en": round(c["en_hit"] / c["en_tot"], 4) if c["en_tot"] else 0.0,
                    }
                    for lbl, c in label_hits.items()
                },
                "examples": examples,
            }

        adversarial = build_adversarial_corpus()
        exp3 = {}
        for name, fn in profiles.items():
            ev_hits = ev_total = ben_fp = ben_total = 0
            cases: list[dict] = []
            for item in adversarial:
                findings, _, _ = fn(item.text)
                has_finding = len(findings) > 0
                cases.append(
                    {
                        "sample_id": item.sample_id,
                        "kind": item.kind,
                        "attack_type": item.attack_type,
                        "detected": has_finding,
                        "spans": [f"{f.category}:{item.text[f.start:f.end]}" for f in findings],
                    }
                )
                if item.kind == "evasion":
                    ev_total += 1
                    ev_hits += int(has_finding)
                else:
                    ben_total += 1
                    ben_fp += int(has_finding)
            exp3[name] = {
                "evasion_detection_rate": round(ev_hits / ev_total, 4) if ev_total else 0.0,
                "benign_fp_rate": round(ben_fp / ben_total, 4) if ben_total else 0.0,
                "cases": cases,
            }

        exp5 = {}
        payloads = {
            "1KiB": ("User email alice@example.com, INN 7707083893. " * 22)[:1024],
            "4KiB": ("User email alice@example.com, INN 7707083893. " * 90)[:4096],
            "16KiB": ("User email alice@example.com, INN 7707083893. " * 360)[:16384],
        }
        for name, fn in profiles.items():
            size_stats = {}
            for label, payload in payloads.items():
                latencies = []
                for _ in range(args.latency_iterations):
                    t0 = time.perf_counter()
                    fn(payload)
                    latencies.append((time.perf_counter() - t0) * 1000.0)
                latencies.sort()
                p95_idx = min(len(latencies) - 1, int(0.95 * len(latencies)))
                size_stats[label] = {
                    "p50_ms": round(statistics.median(latencies), 2),
                    "p95_ms": round(latencies[p95_idx], 2),
                }
            meta = opf_viterbi_meta if "viterbi" in name or "+" in name else (opf_argmax_meta if "argmax" in name else {"load_time_s": 0.0, "rss_mb": 0.0, "vram_mb": 0.0})
            exp5[name] = {**meta, "sizes": size_stats}

        exp4 = {
            "f1_delta": round(exp1["opf-viterbi"]["overall"]["f1"] - exp1["opf-argmax"]["overall"]["f1"], 4),
            "latency_delta_ms": round(exp5["opf-viterbi"]["sizes"]["1KiB"]["p50_ms"] - exp5["opf-argmax"]["sizes"]["1KiB"]["p50_ms"], 2),
        }

        results = {
            "metadata": {
                "platform": platform.platform(),
                "python_version": platform.python_version(),
                "device": args.device,
                "structured_samples": len(structured),
            },
            "exp1_structured": exp1,
            "exp2_narrative": exp2,
            "exp3_adversarial": exp3,
            "exp4_decoding": exp4,
            "exp5_performance": exp5,
        }

        out_json = Path(args.output_json)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

        out_md = Path(args.report_md)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(render_markdown_report(results), encoding="utf-8")
        print(f"Saved JSON to {out_json} and Markdown report to {out_md}")
    finally:
        if opf_client is not None:
            opf_client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
