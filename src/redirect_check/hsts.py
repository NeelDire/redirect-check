"""Parse Strict-Transport-Security header values.

This does not contact the HSTS preload list. It only describes the header.
"""

from __future__ import annotations

from redirect_check.models import HstsPolicy

# 365 days. max-age below this is reported as short.
HSTS_MIN_MAX_AGE = 31_536_000

_TOKEN_CHARS = frozenset(
    "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)


def parse_strict_transport_security(value: str | None) -> HstsPolicy:
    """Parse one header field value.

    ``None`` means the final HTTPS response did not send the header.
    A present value that is empty, syntactically broken, or missing a numeric
    max-age is returned with ``valid=False`` and the original text in ``raw``.
    The first instance of a repeated directive wins. Unknown directives are
    ignored. ``includeSubDomains`` and ``preload`` are recorded from the
    directive name; a value on either flag does not remove it.
    """
    if value is None:
        return _invalid(None)
    try:
        directives = _directives(value)
    except ValueError:
        return _invalid(value)

    max_age: int | None = None
    saw_max_age = False
    bad_max_age = False
    include_subdomains = False
    preload = False
    for name, directive_value in directives:
        if name == "max-age":
            if saw_max_age:
                continue
            saw_max_age = True
            if directive_value is not None and _is_digits(directive_value):
                max_age = int(directive_value)
            else:
                bad_max_age = True
        elif name == "includesubdomains":
            include_subdomains = True
        elif name == "preload":
            preload = True

    if not saw_max_age or bad_max_age:
        return HstsPolicy(
            raw=value,
            max_age=None,
            include_subdomains=include_subdomains,
            preload=preload,
            valid=False,
        )
    return HstsPolicy(
        raw=value,
        max_age=max_age,
        include_subdomains=include_subdomains,
        preload=preload,
        valid=True,
    )


def _invalid(raw: str | None) -> HstsPolicy:
    return HstsPolicy(
        raw=raw,
        max_age=None,
        include_subdomains=False,
        preload=False,
        valid=False,
    )


def _directives(value: str) -> list[tuple[str, str | None]]:
    found: list[tuple[str, str | None]] = []
    for part in _split_semicolons(value):
        if not part.strip():
            continue
        name, directive_value = _parse_directive(part)
        found.append((name.lower(), directive_value))
    return found


def _split_semicolons(value: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_quotes = False
    escaped = False
    for char in value:
        if in_quotes:
            buf.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_quotes = False
            continue
        if char == '"':
            in_quotes = True
            buf.append(char)
            continue
        if char == ";":
            parts.append("".join(buf))
            buf = []
            continue
        buf.append(char)
    if in_quotes or escaped:
        raise ValueError
    parts.append("".join(buf))
    return parts


def _parse_directive(part: str) -> tuple[str, str | None]:
    if "=" in part:
        name, raw_value = part.split("=", 1)
    else:
        name, raw_value = part, None
    name = name.strip()
    if not _is_token(name):
        raise ValueError
    if raw_value is None:
        return name, None
    raw_value = raw_value.strip()
    if raw_value.startswith('"'):
        return name, _unquote(raw_value)
    if not _is_token(raw_value):
        raise ValueError
    return name, raw_value


def _unquote(text: str) -> str:
    if not text.startswith('"'):
        raise ValueError
    chars: list[str] = []
    escaped = False
    closed = False
    for index, char in enumerate(text[1:], start=1):
        if escaped:
            chars.append(char)
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == '"':
            if text[index + 1 :].strip():
                raise ValueError
            closed = True
            break
        if ord(char) < 32 or ord(char) == 127:
            raise ValueError
        chars.append(char)
    if escaped or not closed:
        raise ValueError
    return "".join(chars)


def _is_token(text: str) -> bool:
    return bool(text) and all(char in _TOKEN_CHARS for char in text)


def _is_digits(text: str) -> bool:
    return bool(text) and all("0" <= char <= "9" for char in text)
