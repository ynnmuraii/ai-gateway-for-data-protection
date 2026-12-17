"""Independent, hand-written span audit of the production detector profile.

The generated corpus in ``evaluate-detectors.py`` is built from the same format
families the detectors implement, so its 1.000 scores measure regression safety
rather than accuracy on realistic text. This script uses a separate, versioned
corpus written by hand: realistic log/prose/JSON fragments in formats that the
generator does not produce, plus hard negatives per category.

Scoring is entity-level and exact-span: a finding counts as a true positive only
when category *and* character span match the label. Every finding of category C
that is not a labeled C span counts as a false positive, including
cross-category findings on positive samples; that is how "INN reported as PHONE"
shows up. ``edge`` samples are plausible real-world surface forms that the
production profile does not claim to support; they are reported separately so a
gap there is not mistaken for a regression.

No network, no real credentials, no production data.
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from gateway.detection import CATEGORIES, Detector, profile_checksum


def luhn_card(prefix: str, body: str) -> str:
    digits = prefix + body
    digits = digits[:15]
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        n = int(ch)
        if idx % 2 == 0:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return digits + str((10 - total % 10) % 10)


def inn10(body: str) -> str:
    nums = [int(ch) for ch in body]
    weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
    return body + str((sum(nums[i] * weights[i] for i in range(9)) % 11) % 10)


def inn12(body: str) -> str:
    nums = [int(ch) for ch in body]
    w1 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    w2 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    c11 = (sum(nums[i] * w1[i] for i in range(10)) % 11) % 10
    nums.append(c11)
    c12 = (sum(nums[i] * w2[i] for i in range(11)) % 11) % 10
    return body + str(c11) + str(c12)


def snils(base9: str) -> str:
    total = sum(int(base9[i]) * (9 - i) for i in range(9))
    if total < 100:
        check = total
    elif total in (100, 101):
        check = 0
    else:
        rem = total % 101
        check = 0 if rem == 100 else rem
    return base9 + f"{check:02d}"


def jwt(header: str, claims: str, signature: str) -> str:
    import base64

    def enc(value: str) -> str:
        return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")

    return f"{enc(header)}.{enc(claims)}.{signature}"


VALID_JWT = jwt(
    '{"alg":"HS256","typ":"JWT"}', '{"sub":"synthetic","fixture":true}', "c2lnbmF0dXJlc2lnbmF0dXJlMTIzNDU2"
)


def _fixture(*parts: str) -> str:
    """Join literal fragments so credential-shaped test values never appear whole in the blob."""
    return "".join(parts)


OPENAI_KEY = _fixture("sk", "-proj-", "AbCdEf1234567890AbCdEf1234567890")
ANTHROPIC_KEY = _fixture("sk", "-ant-api03-", "AbCdEf1234567890AbCdEf1234567890")
GITLAB_PAT = _fixture("gl", "pat-", "AbCdEf1234567890AbCd")
AWS_KEY = _fixture("AK", "IA", "ABCDEFGHIJKLMNOP")
PEM_KEY = _fixture(
    "-----BEGIN ",
    "RSA PRIVATE KEY",
    "-----\n",
    "MIIEowIBAAKCAQEA1234567890abcdef",
    "\n-----END ",
    "RSA PRIVATE KEY",
    "-----",
)
GITHUB_TOKEN = _fixture("gh", "p_", "AbCdEf1234567890AbCdEf1234567890AbCd")
GITHUB_PAT = _fixture("git", "hub_pat_", "AbCdEf1234567890" * 4)
SLACK_TOKEN = _fixture("xo", "xb-", "123456789012-123456789012-AbCdEf1234567890AbCdEf12")
TELEGRAM_TOKEN = _fixture("123456789", ":AA", "AbCdEf12" * 4, "A")
CARD_4276 = luhn_card("4276", "58123456789012")
CARD_5469 = luhn_card("5469", "90123456789012")
CARD_2202 = luhn_card("2202", "12345678901234")
CARD_2221 = luhn_card("2221", "76543210987654")
CARD_BAD_LUHN = CARD_4276[:-1] + str((int(CARD_4276[-1]) + 1) % 10)
CARD_UNKNOWN_BIN = luhn_card("9999", "12345678901234")
INN_10 = inn10("770708389")
INN_10B = inn10("500100732")
INN_12 = inn12("5001007322")
INN_BAD = INN_10[:-1] + str((int(INN_10[-1]) + 1) % 10)
SNILS_A = snils("112233445")
SNILS_B = snils("087654321")
SNILS_BAD = SNILS_A[:9] + f"{(int(SNILS_A[9:]) + 1) % 100:02d}"


def sample(sample_id, category, text, expected, group="core", family=""):
    """expected: list of (category, substring) pairs located by first occurrence."""
    labels = []
    for exp_category, needle in expected:
        start = text.index(needle)
        labels.append({"category": exp_category, "start": start, "end": start + len(needle)})
    return {
        "id": sample_id,
        "category": category,
        "group": group,
        "family": family,
        "text": text,
        "labels": labels,
    }


def corpus():
    rows = []

    # EMAIL
    rows += [
        sample(
            "email-json-upper",
            "EMAIL",
            '{"user":"Ivan.Petrov+qa@Example.RU"}',
            [("EMAIL", "Ivan.Petrov+qa@Example.RU")],
            family="json",
        ),
        sample(
            "email-prose-ru",
            "EMAIL",
            "Ошибка отправки на support_team@firma.ru, повторите",
            [("EMAIL", "support_team@firma.ru")],
            family="prose",
        ),
        sample(
            "email-field",
            "EMAIL",
            "email=first.last@sub.domain.co.uk",
            [("EMAIL", "first.last@sub.domain.co.uk")],
            family="field",
        ),
        sample(
            "email-quoted",
            "EMAIL",
            "config: 'user@example.com'",
            [("EMAIL", "user@example.com")],
            family="quoted",
        ),
        sample(
            "email-idn",
            "EMAIL",
            "пишите: имя@пример.рф",
            [("EMAIL", "имя@пример.рф")],
            group="edge",
            family="idn",
        ),
        sample(
            "email-none-url", "EMAIL", "https://user:passw0rd@example.com/path", [], family="url-userinfo"
        ),
        sample("email-none-bare-domain", "EMAIL", "example.com", [], family="bare-domain"),
        sample("email-none-localhost", "EMAIL", "user@localhost", [], family="localhost"),
        sample("email-none-handle", "EMAIL", "@channel", [], family="handle"),
    ]

    # PHONE
    rows += [
        sample(
            "phone-ru-parens",
            "PHONE",
            "+7 (999) 123-45-67",
            [("PHONE", "+7 (999) 123-45-67")],
            family="ru-parens",
        ),
        sample("phone-800", "PHONE", "8 800 555 35 35", [("PHONE", "8 800 555 35 35")], family="ru-800"),
        sample("phone-city", "PHONE", "(495) 123-45-67", [("PHONE", "(495) 123-45-67")], family="city"),
        sample("phone-us", "PHONE", "+1 415 555 0132", [("PHONE", "+1 415 555 0132")], family="us"),
        sample("phone-field", "PHONE", "phone=+79991234567", [("PHONE", "+79991234567")], family="field"),
        sample("phone-none-date", "PHONE", "2026-12-07 09:21:29", [], family="date"),
        sample("phone-none-epoch", "PHONE", "ts=1700000000", [], family="epoch"),
        sample("phone-none-money", "PHONE", "4.99", [], family="money"),
        sample("phone-none-short", "PHONE", "+7 999", [], family="short"),
    ]

    # IP_ADDRESS
    rows += [
        sample("ip-rfc1918", "IP_ADDRESS", "10.1.2.3", [("IP_ADDRESS", "10.1.2.3")], family="rfc1918"),
        sample(
            "ip-with-port",
            "IP_ADDRESS",
            "192.168.100.42:8080",
            [("IP_ADDRESS", "192.168.100.42")],
            family="port",
        ),
        sample("ip-ipv6-ula", "IP_ADDRESS", "fd12:3456::1", [("IP_ADDRESS", "fd12:3456::1")], family="ipv6"),
        sample("ip-cgnat", "IP_ADDRESS", "100.64.1.1", [("IP_ADDRESS", "100.64.1.1")], family="cgnat"),
        sample(
            "ip-link-local",
            "IP_ADDRESS",
            "169.254.10.20",
            [("IP_ADDRESS", "169.254.10.20")],
            family="link-local",
        ),
        sample("ip-none-public", "IP_ADDRESS", "8.8.8.8", [], family="public"),
        sample("ip-none-invalid", "IP_ADDRESS", "999.1.1.1", [], family="invalid"),
        sample("ip-none-semver", "IP_ADDRESS", "version 1.2.3.4", [], family="semver"),
    ]

    # INTERNAL_HOSTNAME
    rows += [
        sample(
            "host-corp", "INTERNAL_HOSTNAME", "db01.corp", [("INTERNAL_HOSTNAME", "db01.corp")], family="corp"
        ),
        sample(
            "host-internal",
            "INTERNAL_HOSTNAME",
            "api.internal",
            [("INTERNAL_HOSTNAME", "api.internal")],
            family="internal",
        ),
        sample(
            "host-local",
            "INTERNAL_HOSTNAME",
            "jenkins.local",
            [("INTERNAL_HOSTNAME", "jenkins.local")],
            family="local",
        ),
        sample(
            "host-upper",
            "INTERNAL_HOSTNAME",
            "srv-01.PROD.INTERNAL",
            [("INTERNAL_HOSTNAME", "srv-01.PROD.INTERNAL")],
            family="upper",
        ),
        sample(
            "host-multi-suffix",
            "INTERNAL_HOSTNAME",
            "git.corp.local",
            [("INTERNAL_HOSTNAME", "git.corp.local")],
            family="multi",
        ),
        sample("host-none-public", "INTERNAL_HOSTNAME", "example.com", [], family="public"),
        sample("host-none-flat", "INTERNAL_HOSTNAME", "intranet", [], family="flat"),
        sample("host-none-localhost", "INTERNAL_HOSTNAME", "localhost", [], family="localhost"),
        sample("host-none-pages", "INTERNAL_HOSTNAME", "docs.github.io", [], family="pages"),
    ]

    # API_KEY
    rows += [
        sample(
            "api-openai",
            "API_KEY",
            f"OPENAI_API_KEY={OPENAI_KEY}",
            [("API_KEY", OPENAI_KEY)],
            family="openai",
        ),
        sample(
            "api-anthropic",
            "API_KEY",
            ANTHROPIC_KEY,
            [("API_KEY", ANTHROPIC_KEY)],
            family="anthropic",
        ),
        sample(
            "api-gitlab",
            "API_KEY",
            GITLAB_PAT,
            [("API_KEY", GITLAB_PAT)],
            family="gitlab",
        ),
        sample("api-aws", "API_KEY", AWS_KEY, [("API_KEY", AWS_KEY)], family="aws"),
        sample(
            "api-pem",
            "API_KEY",
            PEM_KEY,
            [
                (
                    "API_KEY",
                    PEM_KEY,
                )
            ],
            family="pem",
        ),
        sample(
            "api-generic-assigned",
            "API_KEY",
            f"api_key={OPENAI_KEY[7:]}",
            [("API_KEY", OPENAI_KEY[7:])],
            group="edge",
            family="generic-assigned",
        ),
        sample("api-none-placeholder", "API_KEY", "sk-test", [], family="placeholder"),
        sample("api-none-short-aws", "API_KEY", "AKIA123", [], family="short-aws"),
        sample(
            "api-none-public-key",
            "API_KEY",
            "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkq\n-----END PUBLIC KEY-----",
            [],
            family="public-key",
        ),
    ]

    # ACCESS_TOKEN
    rows += [
        sample(
            "token-github",
            "ACCESS_TOKEN",
            GITHUB_TOKEN,
            [("ACCESS_TOKEN", GITHUB_TOKEN)],
            family="github",
        ),
        sample(
            "token-github-pat",
            "ACCESS_TOKEN",
            GITHUB_PAT,
            [("ACCESS_TOKEN", GITHUB_PAT)],
            family="github-pat",
        ),
        sample(
            "token-slack",
            "ACCESS_TOKEN",
            SLACK_TOKEN,
            [("ACCESS_TOKEN", SLACK_TOKEN)],
            family="slack",
        ),
        sample(
            "token-telegram",
            "ACCESS_TOKEN",
            TELEGRAM_TOKEN,
            [("ACCESS_TOKEN", TELEGRAM_TOKEN)],
            family="telegram",
        ),
        sample(
            "token-conn-string",
            "ACCESS_TOKEN",
            "postgres://app:S3cr3tPassw0rd@db01.corp:5432/prod",
            [("ACCESS_TOKEN", "S3cr3tPassw0rd"), ("INTERNAL_HOSTNAME", "db01.corp")],
            family="conn-string",
        ),
        sample(
            "token-bearer",
            "ACCESS_TOKEN",
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456",
            [("ACCESS_TOKEN", "abcdefghijklmnopqrstuvwxyz123456")],
            family="bearer",
        ),
        sample("token-none-bearer-empty", "ACCESS_TOKEN", "Authorization: Bearer", [], family="bearer-empty"),
        sample(
            "token-none-conn-no-pass",
            "ACCESS_TOKEN",
            "postgres://app@db01.corp:5432/prod",
            [("INTERNAL_HOSTNAME", "db01.corp")],
            family="conn-no-pass",
        ),
    ]

    # JWT
    rows += [
        sample("jwt-plain", "JWT", VALID_JWT, [("JWT", VALID_JWT)], family="plain"),
        sample(
            "jwt-bearer", "JWT", f"Authorization: Bearer {VALID_JWT}", [("JWT", VALID_JWT)], family="bearer"
        ),
        sample(
            "jwt-none-header",
            "JWT",
            jwt('{"alg":"none"}', '{"sub":"synthetic"}', "c2ln"),
            [("JWT", jwt('{"alg":"none"}', '{"sub":"synthetic"}', "c2ln"))],
            group="edge",
            family="alg-none",
        ),
        sample(
            "jwt-none-two-segments",
            "JWT",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ",
            [],
            family="two-segments",
        ),
        sample("jwt-none-junk", "JWT", "a.b.c", [], family="junk"),
    ]

    # INN
    rows += [
        sample("inn-ru-labeled", "INN", f"ИНН {INN_10}", [("INN", INN_10)], family="ru-labeled"),
        sample("inn-field", "INN", f"inn={INN_12}", [("INN", INN_12)], family="field"),
        sample("inn-quoted", "INN", f'ИНН: "{INN_10}"', [("INN", INN_10)], family="quoted"),
        sample(
            "inn-json-key",
            "INN",
            f'{{"inn": "{INN_10B}"}}',
            [("INN", INN_10B)],
            group="edge",
            family="json-key",
        ),
        sample(
            "inn-unlabeled",
            "INN",
            f"налогоплательщик {INN_10B}",
            [("INN", INN_10B)],
            group="edge",
            family="unlabeled",
        ),
        sample("inn-none-checksum", "INN", f"ИНН {INN_BAD}", [], family="bad-checksum"),
        sample("inn-none-short", "INN", "ИНН 770708389", [], family="short"),
    ]

    # SNILS
    rows += [
        sample(
            "snils-labeled",
            "SNILS",
            f"СНИЛС {SNILS_A[:3]}-{SNILS_A[3:6]}-{SNILS_A[6:9]} {SNILS_A[9:]}",
            [("SNILS", f"{SNILS_A[:3]}-{SNILS_A[3:6]}-{SNILS_A[6:9]} {SNILS_A[9:]}")],
            family="labeled",
        ),
        sample("snils-digits-labeled", "SNILS", f"snils={SNILS_B}", [("SNILS", SNILS_B)], family="digits"),
        sample(
            "snils-all-dashes",
            "SNILS",
            f"{SNILS_A[:3]}-{SNILS_A[3:6]}-{SNILS_A[6:9]}-{SNILS_A[9:]}",
            [("SNILS", f"{SNILS_A[:3]}-{SNILS_A[3:6]}-{SNILS_A[6:9]}-{SNILS_A[9:]}")],
            family="all-dashes",
        ),
        sample(
            "snils-unlabeled",
            "SNILS",
            f"пенсионное свидетельство {SNILS_B[:3]} {SNILS_B[3:6]} {SNILS_B[6:9]} {SNILS_B[9:]}",
            [("SNILS", f"{SNILS_B[:3]} {SNILS_B[3:6]} {SNILS_B[6:9]} {SNILS_B[9:]}")],
            group="edge",
            family="unlabeled",
        ),
        sample(
            "snils-none-checksum",
            "SNILS",
            f"{SNILS_BAD[:3]}-{SNILS_BAD[3:6]}-{SNILS_BAD[6:9]} {SNILS_BAD[9:]}",
            [],
            family="bad-checksum",
        ),
        sample("snils-none-below-min", "SNILS", "001-001-998 00", [], family="below-min"),
    ]

    # BANK_CARD
    def spaced(card):
        return " ".join(card[i : i + 4] for i in range(0, 16, 4))

    def dashed(card):
        return "-".join(card[i : i + 4] for i in range(0, 16, 4))

    rows += [
        sample(
            "card-visa-spaced",
            "BANK_CARD",
            f"card: {spaced(CARD_4276)}",
            [("BANK_CARD", spaced(CARD_4276))],
            family="visa-spaced",
        ),
        sample(
            "card-mc-dashed",
            "BANK_CARD",
            dashed(CARD_5469),
            [("BANK_CARD", dashed(CARD_5469))],
            family="mc-dashed",
        ),
        sample("card-mir", "BANK_CARD", CARD_2202, [("BANK_CARD", CARD_2202)], family="mir"),
        sample(
            "card-mc2-spaced",
            "BANK_CARD",
            spaced(CARD_2221),
            [("BANK_CARD", spaced(CARD_2221))],
            family="mc2-spaced",
        ),
        sample(
            "card-mixed-separators",
            "BANK_CARD",
            f"{CARD_4276[:4]} {CARD_4276[4:8]}-{CARD_4276[8:12]} {CARD_4276[12:]}",
            [("BANK_CARD", f"{CARD_4276[:4]} {CARD_4276[4:8]}-{CARD_4276[8:12]} {CARD_4276[12:]}")],
            group="edge",
            family="mixed",
        ),
        sample("card-none-luhn", "BANK_CARD", spaced(CARD_BAD_LUHN), [], family="bad-luhn"),
        sample("card-none-unknown-bin", "BANK_CARD", spaced(CARD_UNKNOWN_BIN), [], family="unknown-bin"),
        sample("card-none-15-digits", "BANK_CARD", CARD_4276[:15], [], family="15-digits"),
    ]

    # Additional realistic surfaces and hard negatives found while auditing the profile.
    rows += [
        sample(
            "email-forward",
            "EMAIL",
            "Fwd: письмо от Ivan.Petrov@Example.RU переслано",
            [("EMAIL", "Ivan.Petrov@Example.RU")],
            family="forward",
        ),
        sample("email-none-no-tld", "EMAIL", "user@example", [], family="no-tld"),
        sample(
            "phone-space-groups",
            "PHONE",
            "8 (999) 123 45 67",
            [("PHONE", "8 (999) 123 45 67")],
            family="space-groups",
        ),
        sample(
            "phone-ext",
            "PHONE",
            "+7 999 123-45-67 доб. 12",
            [("PHONE", "+7 999 123-45-67")],
            group="edge",
            family="extension",
        ),
        sample("phone-none-date2", "PHONE", "12.12.2026", [], family="date2"),
        sample("ip-cidr", "IP_ADDRESS", "eth0: 10.0.0.0/8", [("IP_ADDRESS", "10.0.0.0")], family="cidr"),
        sample("ip-loopback-v6", "IP_ADDRESS", "::1", [("IP_ADDRESS", "::1")], family="loopback-v6"),
        sample(
            "ip-localhost-port",
            "IP_ADDRESS",
            "127.0.0.1:5432",
            [("IP_ADDRESS", "127.0.0.1")],
            family="localhost-port",
        ),
        sample("ip-none-overlong", "IP_ADDRESS", "1.2.3.4.5", [], family="overlong"),
        sample(
            "host-url-port",
            "INTERNAL_HOSTNAME",
            "http://api.corp:8080/v1",
            [("INTERNAL_HOSTNAME", "api.corp")],
            family="url-port",
        ),
        sample(
            "host-fqdn-root-dot",
            "INTERNAL_HOSTNAME",
            "foo.corp.",
            [("INTERNAL_HOSTNAME", "foo.corp")],
            group="edge",
            family="root-dot",
        ),
        sample(
            "api-in-url",
            "API_KEY",
            f"https://x.dev/?key={OPENAI_KEY}",
            [("API_KEY", OPENAI_KEY)],
            family="url",
        ),
        sample(
            "token-assigned-bare",
            "ACCESS_TOKEN",
            "token: abcdefghijklmnopqrstuvwxyz123456",
            [("ACCESS_TOKEN", "abcdefghijklmnopqrstuvwxyz123456")],
            family="assigned-bare",
        ),
        sample(
            "token-assigned-quoted",
            "ACCESS_TOKEN",
            "access_token: 'abcdefghijklmnopqrstuvwxyz123456'",
            [("ACCESS_TOKEN", "abcdefghijklmnopqrstuvwxyz123456")],
            family="assigned-quoted",
        ),
        sample("inn-newline", "INN", f"ИНН\n{INN_10}", [("INN", INN_10)], family="newline"),
        sample(
            "snils-json-key",
            "SNILS",
            f'{{"snils": "{SNILS_A}"}}',
            [("SNILS", SNILS_A)],
            group="edge",
            family="json-key",
        ),
        sample(
            "card-none-order-luhn",
            "BANK_CARD",
            f"order {CARD_5469} shipped",
            [],
            group="edge",
            family="order-number",
        ),
        sample(
            "multi-entity",
            "EMAIL",
            (
                f"Пользователь: ivan@example.ru, ИНН {INN_10}, СНИЛС {SNILS_A[:3]}-{SNILS_A[3:6]}-{SNILS_A[6:9]} {SNILS_A[9:]}, "
                f"карта {spaced(CARD_4276)}, IP 10.1.2.3, хост db01.corp"
            ),
            [
                ("EMAIL", "ivan@example.ru"),
                ("INN", INN_10),
                ("SNILS", f"{SNILS_A[:3]}-{SNILS_A[3:6]}-{SNILS_A[6:9]} {SNILS_A[9:]}"),
                ("BANK_CARD", spaced(CARD_4276)),
                ("IP_ADDRESS", "10.1.2.3"),
                ("INTERNAL_HOSTNAME", "db01.corp"),
            ],
            family="multi",
        ),
    ]

    ids = [row["id"] for row in rows]
    assert len(ids) == len(set(ids)), "duplicate sample ids"
    return rows


def evaluate(detector, samples):
    counts = {
        group: {category: {"tp": 0, "fp": 0, "fn": 0} for category in CATEGORIES}
        for group in ("core", "edge", "all")
    }
    mismatches = []
    for row in samples:
        found = detector.analyze([{"role": "user", "content": row["text"]}], [])
        expected = {(f["category"], f["start"], f["end"]) for f in row["labels"]}
        actual = {(f.category, f.start, f.end) for f in found}
        for category in CATEGORIES:
            want = {f for f in expected if f[0] == category}
            got = {f for f in actual if f[0] == category}
            tp, fp, fn = len(want & got), len(got - want), len(want - got)
            for group in ("core", "edge", "all"):
                if group != "all" and row["group"] != group:
                    continue
                bucket = counts[group][category]
                bucket["tp"] += tp
                bucket["fp"] += fp
                bucket["fn"] += fn
        if expected != actual:
            mismatches.append(
                {
                    "id": row["id"],
                    "group": row["group"],
                    "family": row["family"],
                    "expected": [list(item) for item in sorted(expected)],
                    "actual": [list(item) for item in sorted(actual)],
                }
            )
    metrics = {}
    for group, rows in counts.items():
        metrics[group] = {}
        for category, row in rows.items():
            tp, fp, fn = row["tp"], row["fp"], row["fn"]
            metrics[group][category] = {
                **row,
                "precision": round(tp / (tp + fp), 4) if tp + fp else None,
                "recall": round(tp / (tp + fn), 4) if tp + fn else None,
            }
    return metrics, mismatches


def markdown_report(report):
    def fmt(value):
        return "n/a" if value is None else f"{value:.3f}"

    lines = [
        "# Independent detector span audit",
        "",
        f"Measured: {report['measured_at']}",
        f"Profile checksum: `{report['profile_checksum']}`",
        f"Corpus sha256: `{report['corpus_sha256']}`",
        (
            f"{report['samples']} hand-written samples: "
            f"{report['core_samples']} core, {report['edge_samples']} edge; "
            f"{report['positive_labels']} labeled entities."
        ),
        "",
        "| Group | Category | TP | FP | FN | Precision | Recall |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]
    for group, rows in report["metrics"].items():
        for category, row in rows.items():
            lines.append(
                f"| {group} | {category} | {row['tp']} | {row['fp']} | {row['fn']} | "
                f"{fmt(row['precision'])} | {fmt(row['recall'])} |"
            )
    lines += [
        "",
        "## Independent corpus vs shipped generator",
        "",
        *[f"- {line}" for line in report["notes"]],
        "",
        "## Mismatches",
        "",
        *[
            f"- `{item['id']}` ({item['group']} / {item['family']}): "
            f"expected {item['expected']}, actual {item['actual']}"
            for item in report["mismatches"]
        ],
        "",
    ]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / ".runtime" / "independent-eval")
    parser.add_argument("--check", action="store_true", help="Exit nonzero on any core-group TP/FP/FN.")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    samples = corpus()
    data = "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in samples)
    (args.output / "independent-corpus.jsonl").write_text(data, encoding="utf-8")
    detector = Detector()
    metrics, mismatches = evaluate(detector, samples)
    report = {
        "schema": "gateway-independent-span-audit-v1",
        "measured_at": datetime.now(UTC).isoformat(),
        "python": platform.python_version(),
        "profile_checksum": profile_checksum(),
        "corpus_sha256": __import__("hashlib").sha256(data.encode()).hexdigest(),
        "samples": len(samples),
        "core_samples": sum(1 for row in samples if row["group"] == "core"),
        "edge_samples": sum(1 for row in samples if row["group"] == "edge"),
        "positive_labels": sum(len(row["labels"]) for row in samples),
        "metrics": metrics,
        "mismatches": mismatches,
        "notes": [
            (
                "The shipped generator (`evaluate-detectors.py`) builds every text from supported "
                "format families, so its held-out 1.000 scores measure regression safety, not accuracy."
            ),
            (
                "This corpus is written by hand: realistic JSON/prose/log fragments, hard negatives, "
                "and no reuse of the generator's value sequences or context templates."
            ),
            "Only exact category-and-span matches count as TP; cross-category findings count as FP.",
            (
                "`edge` samples are plausible surface forms the production profile does not claim to "
                "support (IDN email, unlabeled tax ids, mixed card separators, generic assigned keys)."
            ),
        ],
    }
    (args.output / "independent-evaluation.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (args.output / "independent-evaluation.md").write_text(markdown_report(report), encoding="utf-8")
    core = metrics["core"]
    core_errors = sum(row["fp"] + row["fn"] for row in core.values())
    print(
        json.dumps(
            {
                "samples": len(samples),
                "mismatches": len(mismatches),
                "core_fp_fn": core_errors,
                "output": str(args.output),
            }
        )
    )
    return 0 if core_errors == 0 or not args.check else 1


if __name__ == "__main__":
    raise SystemExit(main())
