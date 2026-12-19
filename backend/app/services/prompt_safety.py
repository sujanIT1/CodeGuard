"""Step 6.5: uploaded code is untrusted DATA. Keep it from breaking out of its block."""
import re
import secrets

MAX_CHARS = 8000
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
TAG = re.compile(r"</?\s*(finding|code)\b[^>]*>", re.I)

INJECTION_SIGNS = {
    "ignore previous instructions": re.compile(r"ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?)", re.I),
    "disregard instructions": re.compile(r"disregard\s+(all\s+|any\s+)?(previous|prior|above|the)\b", re.I),
    "role change": re.compile(r"\byou\s+are\s+now\b|\bact\s+as\b", re.I),
    "system prompt": re.compile(r"system\s+prompt", re.I),
    "new instructions": re.compile(r"new\s+instructions?\s*:", re.I),
    "secret request": re.compile(r"(reveal|print|output|send|return)\b.{0,40}(api[\s_-]?key|secret|password|environment)", re.I),
}


def new_boundary() -> str:
    """A random marker per request, so uploaded code cannot guess the closing tag."""
    return secrets.token_hex(6)


def sanitize_untrusted(text, max_chars: int = MAX_CHARS) -> str:
    text = CONTROL.sub("", str(text))
    text = TAG.sub(lambda m: m.group(0).replace("<", "&lt;").replace(">", "&gt;"), text)
    if len(text) > max_chars:
        text = text[:max_chars] + "\n[truncated]"
    return text


def wrap_untrusted(label: str, text, boundary: str) -> str:
    return f"<{label}-{boundary}>\n{sanitize_untrusted(text)}\n</{label}-{boundary}>"


def injection_warnings(*texts) -> list[str]:
    """Tell the user when the code looks like it is talking to an AI."""
    joined = "\n".join(str(t) for t in texts)
    found = [name for name, pattern in INJECTION_SIGNS.items() if pattern.search(joined)]
    if not found:
        return []
    return ["The code contains text that looks like instructions to an AI "
            f"({', '.join(found)}). It was treated as data and ignored."]