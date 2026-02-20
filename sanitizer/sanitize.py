"""Strip sensitive information from text: names, companies, API keys, passwords, etc."""

import re
from typing import List, Tuple

# Placeholder used for redacted spans (single token to avoid re-matching)
REDACT = "[REDACTED]"

# Patterns applied in order. (pattern, replacement or None to use REDACT)
PATTERNS: List[Tuple[re.Pattern, str | None]] = []


def _add(pattern: str, replacement: str | None = None, flags: int = 0) -> None:
    PATTERNS.append((re.compile(pattern, flags), replacement))


# API keys / secrets (common shapes)
_add(r'\b(?:api[_-]?key|apikey)\s*[:=]\s*["\']?[a-zA-Z0-9_\-]{20,}["\']?', None)
_add(r'\b(?:secret|password|passwd|pwd)\s*[:=]\s*["\']?[^\s"\']+["\']?', None)
_add(r'\b[A-Za-z0-9_\-]{32,}\b', None)  # long token-like strings (e.g. AWS keys)
_add(r'ghp_[a-zA-Z0-9]{36}', None)  # GitHub personal access token
_add(r'gho_[a-zA-Z0-9]{36}', None)
_add(r'sk-[a-zA-Z0-9]{20,}', None)   # OpenAI-style keys

# Passwords in URLs (redact user:pass in scheme://user:pass@host)
_add(r'://[^:@\s]+:[^@\s]+@', f'://***:{REDACT}@')

# Email addresses
_add(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', None)

# Credit card-like numbers (13–19 digits with optional spaces/dashes)
_add(r'\b(?:\d[-\s]*){13,19}\b', None)

# IP addresses (optional: redact last octet or full)
_add(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', None)

# Company-like names (CamelCase with common suffixes)
_add(r'\b[A-Z][a-z]+(?:Inc|LLC|Ltd|Corp|Corporation|Company|Co\.?|GmbH)\b', None, re.IGNORECASE)

# Proper names: two or more capitalized words (simple heuristic)
_add(r'\b([A-Z][a-z]+(?:\s+[A-Z][a-z]+)+)\b', None)

# Phone numbers (US-style and generic)
_add(r'\b(?:\+?1[-.\s]*)?\(?\d{3}\)?[-.\s]*\d{3}[-.\s]*\d{4}\b', None)
_add(r'\b\+\d{1,3}[-.\s]?\d{2,4}[-.\s]?\d{2,4}[-.\s]?\d{2,4}\b', None)


def sanitize(text: str) -> str:
    """Return text with sensitive patterns replaced by REDACT."""
    out = text
    for pat, repl in PATTERNS:
        if repl is None:
            out = pat.sub(REDACT, out)
        else:
            out = pat.sub(repl, out)
    # Collapse repeated REDACT and trim spaces
    out = re.sub(rf'(\s*{re.escape(REDACT)}\s*)+', f" {REDACT} ", out)
    return out.strip()
