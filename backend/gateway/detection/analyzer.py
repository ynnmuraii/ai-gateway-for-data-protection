import base64
import hashlib
import importlib.metadata
import importlib.util
import ipaddress
import json
import re
from collections import OrderedDict, deque

from .types import CATEGORIES, DetectorError, Finding, validate_messages

LANGUAGES = {"ru": "ru_core_news_sm", "en": "en_core_web_sm"}
NLP_EXCLUDED_PIPES = ("tok2vec", "tagger", "morphologizer", "parser", "attribute_ruler", "lemmatizer", "ner", "senter")
PRIVATE_CIDRS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
    "fe80::/10",
    "::1/128",
)
HOST_SUFFIXES = (".internal", ".corp", ".local")
IP_CANDIDATE = re.compile(
    r"(?<![\w.:])(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[a-fA-F0-9]*:[a-fA-F0-9:.]+)(?![\w]|\.\w)"
)
HOST_CANDIDATE = re.compile(
    r"(?<![\w.-])[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+(?![\w.-])"
)
SPRINT2_CATEGORIES = (
    "EMAIL",
    "PHONE",
    "IP_ADDRESS",
    "INTERNAL_HOSTNAME",
    "API_KEY",
    "ACCESS_TOKEN",
    "JWT",
)
SIGNATURES_V1 = (
    ("API_KEY", "aws-access-key-v1", r"(?<![\w])(?:AKIA|ASIA)[A-Z0-9]{16}(?![\w])"),
    ("API_KEY", "openai-key-v1", r"(?<![\w-])sk-(?:(?:proj|svcacct)-)?[A-Za-z0-9_-]{20,200}(?![\w-])"),
    (
        "ACCESS_TOKEN",
        "github-token-v1",
        r"(?<![\w])(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,255})(?![\w])",
    ),
    (
        "ACCESS_TOKEN",
        "slack-token-v1",
        r"(?<![\w-])xox[baprs]-[0-9]{8,16}-[0-9]{8,16}-[A-Za-z0-9]{16,64}(?![\w-])",
    ),
)
SIGNATURES = (
    ("API_KEY", "anthropic-key-v1", r"(?<![\w-])sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,200}(?![\w-])"),
    *SIGNATURES_V1,
    ("API_KEY", "gitlab-pat-v1", r"(?<![\w-])glpat-[A-Za-z0-9_-]{20,64}(?![\w-])"),
    (
        "API_KEY",
        "private-key-v1",
        r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP) )?PRIVATE KEY-----[\s\S]{16,4096}?-----END (?:(?:RSA|EC|DSA|OPENSSH|PGP) )?PRIVATE KEY-----",
    ),
    ("ACCESS_TOKEN", "telegram-bot-token-v1", r"(?<![\w:-])\d{8,10}:AA[A-Za-z0-9_-]{33}(?![\w-])"),
)
COMPILED_SIGNATURES = [
    (category, recognizer, re.compile(pattern)) for category, recognizer, pattern in SIGNATURES
]
JWT_CANDIDATE = re.compile(
    r"(?<![\w.-])[A-Za-z0-9_-]{2,2731}\.[A-Za-z0-9_-]{2,21846}\.[A-Za-z0-9_-]{2,2731}(?![\w.-])"
)
CONN_STRING_CRED = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?)://[^/\s:@]{1,128}:([^/\s@]{8,256})@[^\s/]+",
    re.IGNORECASE,
)
TOKEN_ASSIGNMENT = re.compile(
    r"(?:\bauthorization\s*:\s*bearer\s+|\b(?:access[_-]?token|token)\s*[:=]\s*[\"']?)([A-Za-z0-9._~+/-]{16,2048}=*)",
    re.IGNORECASE,
)
INN_CANDIDATE = re.compile(
    r"(?<![A-Za-zА-Яа-яЁё0-9_])(?:инн|inn)\s*[:=#]?\s*[\"']?(\d{10}|\d{12})(?!\d)",
    re.IGNORECASE,
)
SNILS_FORMATTED = re.compile(r"(?<!\d)(\d{3}[- ]\d{3}[- ]\d{3}[- ]\d{2})(?!\d)")
SNILS_CONTEXT = re.compile(
    r"(?<![A-Za-zА-Яа-яЁё0-9_])(?:снилс|snils)\s*[:=#]?\s*[\"']?(\d{11})(?!\d)",
    re.IGNORECASE,
)
BANK_CARD_CANDIDATE = re.compile(r"(?<![\w-])((?:\d{4}[- ]?){3}\d{4})(?![\w-])")
BASE64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,512}={0,2}(?![A-Za-z0-9+/=_-])")
ZERO_WIDTH_CHARS = frozenset("\u200b\u200c\u200d\ufeff\u00ad")
EMAIL_FIELD_PREFIX = re.compile(r"(?:e-?mail(?:_address)?|address)=", re.IGNORECASE)
URL_USERINFO_PREFIX = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/@]*$", re.IGNORECASE)
LABELED_ID_CONTEXT = re.compile(
    r"(?<![A-Za-zА-Яа-яЁё0-9_])(?:инн|inn|снилс|snils)\s*[:=#]?\s*[\"']?(\d{9,12})(?!\d)",
    re.IGNORECASE,
)

def profile_manifest(cidrs=PRIVATE_CIDRS, hostname_suffixes=HOST_SUFFIXES):
    packages = {}
    for name in ("presidio-analyzer", "phonenumbers", "spacy", *LANGUAGES.values()):
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = "missing"
    return {
        "schema": "gateway-detector-v1",
        "enabled_categories": list(CATEGORIES),
        "packages": packages,
        "languages": LANGUAGES,
        "nlp_pipeline": {"mode": "tokenizer-only", "excluded": NLP_EXCLUDED_PIPES},
        "regions": ["RU", "US", "GB"],
        "cidrs": list(cidrs),
        "hostname_suffixes": list(hostname_suffixes),
        "signatures": SIGNATURES,
        "patterns": {
            "ip": IP_CANDIDATE.pattern,
            "hostname": HOST_CANDIDATE.pattern,
            "jwt": JWT_CANDIDATE.pattern,
            "assigned_token": TOKEN_ASSIGNMENT.pattern,
            "conn_string_cred": CONN_STRING_CRED.pattern,
            "inn": INN_CANDIDATE.pattern,
            "snils_formatted": SNILS_FORMATTED.pattern,
            "snils_context": SNILS_CONTEXT.pattern,
            "bank_card": BANK_CARD_CANDIDATE.pattern,
            "base64_secret": BASE64_CANDIDATE.pattern,
        },
        "thresholds": {"email-local-v1": 0.5, "phone-v1": 0.4},
        "coordinates": "original-python-unicode-half-open-v1",
        "validators": "local-format-v2",
        "span_normalization": {"email_field_prefix": EMAIL_FIELD_PREFIX.pattern, "phone_wrappers": "unbalanced-v1"},
        "anti_evasion": "zero-width-and-base64-v1",
        "dictionary": "exact-or-explicit-ignorecase-unicode-boundaries-v1",
    }


def profile_checksum(cidrs=PRIVATE_CIDRS, hostname_suffixes=HOST_SUFFIXES):
    data = json.dumps(profile_manifest(cidrs, hostname_suffixes), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(data.encode()).hexdigest()


def sprint1_profile_checksum():
    return previous_profile_checksums()["sprint1"]


def previous_profile_checksums():
    """Only reviewed saved bundles qualify; model/package version drift still needs review."""
    current = profile_manifest()
    legacy_patterns = {
        "ip": IP_CANDIDATE.pattern,
        "hostname": HOST_CANDIDATE.pattern,
        "jwt": JWT_CANDIDATE.pattern,
        "assigned_token": TOKEN_ASSIGNMENT.pattern,
    }
    s2_current = current.copy()
    s2_current.pop("anti_evasion")
    s2_current["enabled_categories"] = list(SPRINT2_CATEGORIES)
    s2_current["signatures"] = SIGNATURES_V1
    s2_current["patterns"] = legacy_patterns
    s2_current["validators"] = "local-format-v1"
    checksums = {
        "sprint2-current": hashlib.sha256(
            json.dumps(s2_current, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
    }
    manifest = s2_current.copy()
    manifest.pop("span_normalization")
    manifest.pop("nlp_pipeline")
    for name, categories in (
        ("sprint1", ["EMAIL", "JWT"]),
        ("prototype", None),
        ("sprint2-initial", list(SPRINT2_CATEGORIES)),
    ):
        previous = manifest.copy()
        if categories is None:
            previous.pop("enabled_categories")
        else:
            previous["enabled_categories"] = categories
        data = json.dumps(previous, sort_keys=True, separators=(",", ":"))
        checksums[name] = hashlib.sha256(data.encode()).hexdigest()
    return checksums

def _valid_jwt(value):
    try:
        decoded = []
        for part, bound in zip(value.split("."), (2048, 16384, 2048)):
            payload = base64.b64decode(part + "=" * (-len(part) % 4), altchars=b"-_", validate=True)
            if len(payload) > bound:
                return False
            decoded.append(payload)
        header, claims = json.loads(decoded[0]), json.loads(decoded[1])
        return (
            isinstance(header, dict)
            and isinstance(header.get("alg"), str)
            and 1 <= len(header["alg"]) <= 64
            and isinstance(claims, dict)
            and bool(decoded[2])
        )
    except (ValueError, UnicodeError, IndexError, RecursionError):
        return False



def _valid_inn(digits: str) -> bool:
    if not digits.isdigit() or digits.startswith("00") or len(set(digits)) == 1:
        return False
    nums = [ord(ch) - 48 for ch in digits]
    if len(nums) == 10:
        weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        return nums[9] == (sum(nums[i] * weights[i] for i in range(9)) % 11) % 10
    if len(nums) == 12:
        w1 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        w2 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        c11 = (sum(nums[i] * w1[i] for i in range(10)) % 11) % 10
        c12 = (sum(nums[i] * w2[i] for i in range(11)) % 11) % 10
        return nums[10] == c11 and nums[11] == c12
    return False


def _valid_snils(raw: str) -> bool:
    digits = "".join(ch for ch in raw if ch.isdigit())
    if len(digits) != 11 or int(digits[:9]) <= 1001998:
        return False
    total = sum((ord(digits[i]) - 48) * (9 - i) for i in range(9))
    if total < 100:
        expected = total
    elif total in (100, 101):
        expected = 0
    else:
        rem = total % 101
        expected = 0 if rem == 100 else rem
    return expected == int(digits[9:11])


def _valid_bank_card(raw: str) -> bool:
    if "-" in raw and " " in raw:
        return False
    digits = "".join(ch for ch in raw if ch.isdigit())
    if len(digits) != 16 or len(set(digits)) == 1:
        return False
    prefix2, prefix4 = int(digits[:2]), int(digits[:4])
    known_bin = (
        digits[0] == "4"
        or 51 <= prefix2 <= 55
        or 2221 <= prefix4 <= 2720
        or 2200 <= prefix4 <= 2204
    )
    if not known_bin:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _decode_base64_secret(value: str) -> str | None:
    normalized = value.replace("-", "+").replace("_", "/")
    padded = normalized + "=" * (-len(normalized) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    for category, _recognizer, pattern in COMPILED_SIGNATURES:
        if pattern.search(decoded):
            return category
    for match in JWT_CANDIDATE.finditer(decoded):
        if _valid_jwt(match.group()):
            return "JWT"
    if CONN_STRING_CRED.search(decoded):
        return "ACCESS_TOKEN"
    return None


def _strip_zero_width(text: str) -> tuple[str, list[int]]:
    chars = []
    index_map = []
    for idx, ch in enumerate(text):
        if ch not in ZERO_WIDTH_CHARS:
            chars.append(ch)
            index_map.append(idx)
    return "".join(chars), index_map

def _boundary(text, start, end, hostname=False):
    extra = ".-" if hostname else ""
    return (
        start == 0 or not (text[start - 1].isalnum() or text[start - 1] == "_" or text[start - 1] in extra)
    ) and (end == len(text) or not (text[end].isalnum() or text[end] == "_" or text[end] in extra))


def _recognizer_span(text, start, end, category):
    if category == "EMAIL":
        # Known log field labels are context; '=' and '+' elsewhere remain valid local-part characters.
        candidate = text[start:end]
        prefix = EMAIL_FIELD_PREFIX.match(candidate)
        if prefix and prefix.end() < candidate.rfind("@"):
            start += prefix.end()
    elif category == "PHONE":
        while start < end and text[start] == "[":
            start += 1
        while start < end and text[start] == "(" and text[start:end].count("(") > text[start:end].count(")"):
            start += 1
    return start, end


_DICTIONARY_CACHE_LIMIT = 16


class _AhoCorasick:
    """Exact multi-pattern matcher with linear-time search over Python Unicode offsets."""

    __slots__ = ("_fail", "_outputs", "_transitions")

    def __init__(self, entries: list[tuple[str, str]]):
        transitions: list[dict[str, int]] = [{}]
        outputs: list[list[tuple[str, int]]] = [[]]
        seen = set()
        for category, value in entries:
            pair = (category, value)
            if pair in seen:
                continue
            seen.add(pair)
            state = 0
            for ch in value:
                nxt = transitions[state].get(ch)
                if nxt is None:
                    nxt = len(transitions)
                    transitions[state][ch] = nxt
                    transitions.append({})
                    outputs.append([])
                state = nxt
            outputs[state].append((category, len(value)))
        fail = [0] * len(transitions)
        queue: deque[int] = deque()
        for nxt in transitions[0].values():
            queue.append(nxt)
        while queue:
            state = queue.popleft()
            for ch, nxt in transitions[state].items():
                queue.append(nxt)
                fallback = fail[state]
                while fallback and ch not in transitions[fallback]:
                    fallback = fail[fallback]
                fail[nxt] = transitions[fallback].get(ch, 0)
                if outputs[fail[nxt]]:
                    outputs[nxt].extend(outputs[fail[nxt]])
        self._transitions = transitions
        self._fail = fail
        self._outputs = outputs

    def iter_matches(self, text: str):
        transitions = self._transitions
        fail = self._fail
        outputs = self._outputs
        state = 0
        for end, ch in enumerate(text, 1):
            while state and ch not in transitions[state]:
                state = fail[state]
            state = transitions[state].get(ch, 0)
            if outputs[state]:
                for category, length in outputs[state]:
                    yield end - length, end, category


class _DictionaryMatcher:
    __slots__ = ("_case_insensitive", "_exact")

    def __init__(self, entries: tuple[tuple[str, str, str], ...]):
        exact = [(category, value) for category, value, mode in entries if mode == "exact"]
        self._exact = _AhoCorasick(exact) if exact else None
        self._case_insensitive = [
            (category, re.compile(re.escape(value), re.IGNORECASE))
            for category, value, mode in entries
            if mode == "case_insensitive"
        ]

    def iter_matches(self, text: str):
        if self._exact is not None:
            yield from self._exact.iter_matches(text)
        for category, pattern in self._case_insensitive:
            for match in pattern.finditer(text):
                yield match.start(), match.end(), category


class Detector:
    """Immutable local RU/EN Presidio engine plus deterministic format recognizers."""

    def __init__(self, *, protected_cidrs=PRIVATE_CIDRS, hostname_suffixes=HOST_SUFFIXES):
        if any(importlib.util.find_spec(model) is None for model in LANGUAGES.values()):
            raise DetectorError("detector_models_missing")
        try:
            import phonenumbers
            import spacy
            from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
            from presidio_analyzer.nlp_engine import SpacyNlpEngine
            from presidio_analyzer.predefined_recognizers import EmailRecognizer, PhoneRecognizer

            class LocalEmailRecognizer(EmailRecognizer):
                # Presidio's default validator uses tldextract, which may download/cache a PSL.
                def validate_result(self, pattern_text):
                    local, domain = pattern_text.rsplit("@", 1)
                    return (
                        0 < len(local) <= 64
                        and not local.startswith(".")
                        and ".." not in local
                        and len(domain) <= 253
                        and all(0 < len(label) <= 63 for label in domain.split("."))
                    )

            engine = SpacyNlpEngine(
                models=[{"lang_code": lang, "model_name": name} for lang, name in LANGUAGES.items()]
            )
            # Load installed packages directly; never call SpacyNlpEngine.load(), which downloads missing weights.
            # These recognizers use regex/phone parsing; NER, tagging and parsing add no findings.
            engine.nlp = {lang: spacy.load(name, exclude=NLP_EXCLUDED_PIPES) for lang, name in LANGUAGES.items()}
            registry = RecognizerRegistry(supported_languages=list(LANGUAGES))
            for lang in LANGUAGES:
                registry.add_recognizer(
                    LocalEmailRecognizer(
                        supported_language=lang, supported_entity="EMAIL", name="email-local-v1"
                    )
                )
                registry.add_recognizer(
                    PhoneRecognizer(
                        supported_language=lang,
                        supported_entity="PHONE",
                        supported_regions=("RU", "US", "GB"),
                        name="phone-v1",
                    )
                )
            self.engine = AnalyzerEngine(
                registry=registry,
                nlp_engine=engine,
                supported_languages=list(LANGUAGES),
                log_decision_process=False,
            )
            # Metadata imports read installed files; complete these before handling any original input.
            phonenumbers.PhoneMetadata.load_all()
            self.networks = tuple(ipaddress.ip_network(cidr) for cidr in protected_cidrs)
            self.suffixes = tuple(suffix.lower() for suffix in hostname_suffixes)
            if any(not re.fullmatch(r"\.[a-z0-9.-]+", suffix) for suffix in self.suffixes):
                raise ValueError
            self.checksum = profile_checksum(protected_cidrs, hostname_suffixes)
            self._dictionary_cache: OrderedDict[tuple[tuple[str, str, str], ...], _DictionaryMatcher] = (
                OrderedDict()
            )
        except Exception:  # noqa: BLE001 - third-party model errors must not expose sensitive diagnostics
            raise DetectorError("detector_initialization_failed") from None

    def _compile_dictionaries(self, dictionaries: list[dict]) -> _DictionaryMatcher | None:
        if not dictionaries:
            return None
        validated = []
        for row in dictionaries:
            if not isinstance(row, dict):
                raise DetectorError("invalid_dictionary")
            category, value = row.get("category"), row.get("entry_value", row.get("value"))
            mode = row.get("match_mode", "exact")
            if (
                category not in CATEGORIES
                or not isinstance(value, str)
                or not 1 <= len(value) <= 2048
                or mode not in {"exact", "case_insensitive"}
            ):
                raise DetectorError("invalid_dictionary")
            validated.append((category, value, mode))
        key = tuple(validated)
        matcher = self._dictionary_cache.get(key)
        if matcher is not None:
            self._dictionary_cache.move_to_end(key)
            return matcher
        matcher = _DictionaryMatcher(key)
        self._dictionary_cache[key] = matcher
        if len(self._dictionary_cache) > _DICTIONARY_CACHE_LIMIT:
            self._dictionary_cache.popitem(last=False)
        return matcher

    def analyze(self, messages: list[dict], dictionaries: list[dict]) -> list[Finding]:
        validate_messages(messages)
        dictionary_matcher = self._compile_dictionaries(dictionaries)
        results = {}
        for index, message in enumerate(messages):
            text = message["content"]

            def add(start, end, category, score, recognizer, index=index):
                identity = (index, start, end, category)
                if identity not in results or results[identity].score < score:
                    results[identity] = Finding(index, start, end, category, score, recognizer)

            # Both EMAIL and PHONE recognizers scan raw text with identical rules across
            # loaded languages; a single pass avoids duplicate Presidio work without changing spans.
            for f in self.engine.analyze(
                text=text, language="en", entities=["EMAIL", "PHONE"], score_threshold=0.4
            ):
                threshold = 0.5 if f.entity_type == "EMAIL" else 0.4
                start, end = _recognizer_span(text, f.start, f.end, f.entity_type)
                if (
                    f.entity_type == "EMAIL"
                    and URL_USERINFO_PREFIX.search(text[max(0, start - 256) : start])
                ):
                    continue
                if f.score >= threshold and _boundary(text, start, end):
                    add(
                        start,
                        end,
                        f.entity_type,
                        f.score,
                        "email-local-v1" if f.entity_type == "EMAIL" else "phone-v1",
                    )
            for match in IP_CANDIDATE.finditer(text):
                try:
                    candidate = match.group().rstrip(".")
                    address = ipaddress.ip_address(candidate)
                    mapped = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) else None
                    if any(
                        address in network or (mapped is not None and mapped in network)
                        for network in self.networks
                    ):
                        add(
                            match.start(),
                            match.start() + len(candidate),
                            "IP_ADDRESS",
                            1.0,
                            "protected-ip-v1",
                        )
                except ValueError:
                    pass
            for match in HOST_CANDIDATE.finditer(text):
                if match.group().lower().endswith(self.suffixes):
                    add(*match.span(), "INTERNAL_HOSTNAME", 1.0, "hostname-suffix-v1")
            def scan_structured(source: str, remap=None):
                def emit(start, end, category, score, recognizer):
                    if remap is not None:
                        start, end = remap[start], remap[end - 1] + 1
                    add(start, end, category, score, recognizer)

                for category, recognizer, pattern in COMPILED_SIGNATURES:
                    for match in pattern.finditer(source):
                        emit(*match.span(), category, 1.0, recognizer)
                for match in JWT_CANDIDATE.finditer(source):
                    if _valid_jwt(match.group()):
                        emit(*match.span(), "JWT", 1.0, "jwt-structure-v1")
                for match in CONN_STRING_CRED.finditer(source):
                    emit(*match.span(1), "ACCESS_TOKEN", 0.95, "connection-string-cred-v1")
                for match in INN_CANDIDATE.finditer(source):
                    if _valid_inn(match.group(1)):
                        emit(*match.span(1), "INN", 1.0, "ru-inn-v1")
                for match in SNILS_FORMATTED.finditer(source):
                    start, end = match.span(1)
                    if _boundary(source, start, end) and _valid_snils(match.group(1)):
                        emit(start, end, "SNILS", 1.0, "ru-snils-v1")
                for match in SNILS_CONTEXT.finditer(source):
                    if _valid_snils(match.group(1)):
                        emit(*match.span(1), "SNILS", 1.0, "ru-snils-v1")
                for match in BANK_CARD_CANDIDATE.finditer(source):
                    if _valid_bank_card(match.group(1)):
                        emit(*match.span(1), "BANK_CARD", 1.0, "bank-card-luhn-v1")
                if dictionary_matcher is not None:
                    for start, end, category in dictionary_matcher.iter_matches(source):
                        if _boundary(source, start, end, hostname=category == "INTERNAL_HOSTNAME"):
                            emit(start, end, category, 1.0, "dictionary-v1")

            def scan_token_assignments(source: str, remap=None, msg_index=index):
                for match in TOKEN_ASSIGNMENT.finditer(source):
                    start, end = match.span(1)
                    if remap is not None:
                        start, end = remap[start], remap[end - 1] + 1
                    if not any(
                        f.message_index == msg_index
                        and f.start < end
                        and start < f.end
                        and f.category in {"API_KEY", "ACCESS_TOKEN", "JWT"}
                        for f in results.values()
                    ):
                        add(start, end, "ACCESS_TOKEN", 0.8, "assigned-token-v1")

            scan_structured(text)
            scan_token_assignments(text)
            if any(ch in ZERO_WIDTH_CHARS for ch in text):
                cleaned, index_map = _strip_zero_width(text)
                if cleaned:
                    scan_structured(cleaned, index_map)
                    scan_token_assignments(cleaned, index_map)
            for match in BASE64_CANDIDATE.finditer(text):
                start, end = match.span()
                if any(
                    f.message_index == index
                    and f.start < end
                    and start < f.end
                    and f.category in {"API_KEY", "ACCESS_TOKEN", "JWT"}
                    for f in results.values()
                ):
                    continue
                secret_category = _decode_base64_secret(match.group())
                if secret_category is not None:
                    add(start, end, secret_category, 0.95, "base64-secret-v1")
            # Suppress low-confidence Presidio phone matches inside IDs/cards or explicit INN/SNILS fields.
            non_phone_numeric = [
                (f.start, f.end)
                for f in results.values()
                if f.message_index == index and f.category in {"INN", "SNILS", "BANK_CARD"}
            ]
            non_phone_numeric.extend(match.span(1) for match in LABELED_ID_CONTEXT.finditer(text))
            if non_phone_numeric:
                for key in list(results):
                    if (
                        key[0] == index
                        and key[3] == "PHONE"
                        and any(s < key[2] and key[1] < e for s, e in non_phone_numeric)
                    ):
                        del results[key]
        return sorted(results.values(), key=lambda f: (f.message_index, f.start, f.end, f.category))
