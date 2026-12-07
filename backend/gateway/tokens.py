"""Token accounting helpers. Pure functions: counts in, counts out, no text retained."""

# Deterministic heuristic documented in docs/public/operations.md: an estimate is
# max(1, len(text) // 4) over the outbound masked text, never over raw input.
CHARS_PER_TOKEN = 4
PROVIDER = "provider"
ESTIMATED = "estimated"
NONE = "none"
SOURCES = (PROVIDER, ESTIMATED, NONE)


def estimate_tokens(text):
    """Approximate token count of a text without contacting a tokenizer."""
    if not text:
        return 0
    return max(1, len(text) // CHARS_PER_TOKEN)


def _count(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def provider_usage(usage):
    """Return validated provider counts, or None when the provider reported nothing usable."""
    if not isinstance(usage, dict):
        return None
    prompt = _count(usage.get("prompt_tokens"))
    completion = _count(usage.get("completion_tokens"))
    total = _count(usage.get("total_tokens"))
    if prompt is None or completion is None:
        return None
    if total is None:
        total = prompt + completion
    return {
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": total,
        "token_source": PROVIDER,
    }


def estimate_usage(prompt_text, completion_text):
    """Fallback accounting over already-masked text; None when nothing can be measured."""
    prompt = estimate_tokens(prompt_text)
    completion = estimate_tokens(completion_text)
    if not prompt and not completion:
        return None
    return {
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": prompt + completion,
        "token_source": ESTIMATED,
    }


def no_usage():
    return {
        "prompt_tokens": None,
        "completion_tokens": None,
        "total_tokens": None,
        "token_source": NONE,
    }


def resolve_usage(usage, prompt_text, completion_text):
    """Provider counts win; otherwise the documented estimate; otherwise explicit absence."""
    return provider_usage(usage) or estimate_usage(prompt_text, completion_text) or no_usage()


def with_usage_requested(body):
    """Ask an OpenAI-compatible provider to emit usage on streamed responses."""
    if not body.get("stream") or body.get("stream_options") is not None:
        return body
    return body | {"stream_options": {"include_usage": True}}
