from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_SECRET_FIELD = re.compile(
    r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|"
    r"x-api-key|api[_-]?key|password|passwd|secret|client[_-]?secret|"
    r"private[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"session[_-]?token)\b(\s*[:=]\s*)([^\r\n]+)"
)
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
_SECRET_QUERY = {
    "access_token", "token", "api_key", "apikey", "x-api-key", "key", "password",
    "secret", "client_secret", "session", "sessionid", "session_token", "jwt", "code",
}
_SECRET_FLAGS = {"--cookie", "--token", "--api-key", "--password", "--authorization"}


def redact_text(value: str) -> str:
    value = _SECRET_FIELD.sub(lambda match: f"{match.group(1)}{match.group(2)}[REDACTED]", value)
    value = _BEARER.sub("Bearer [REDACTED]", value)
    value = _JWT.sub("[REDACTED JWT]", value)
    return _redact_url_queries(value)


def redact_argv(argv) -> list[str]:
    result = []
    mask_next = False
    for argument in argv:
        if mask_next:
            result.append("[REDACTED]")
            mask_next = False
            continue
        lowered = str(argument).lower()
        if lowered in _SECRET_FLAGS:
            result.append(str(argument))
            mask_next = True
        elif any(lowered.startswith(flag + "=") for flag in _SECRET_FLAGS):
            result.append(str(argument).split("=", 1)[0] + "=[REDACTED]")
        else:
            result.append(redact_text(str(argument)))
    return result


def _redact_url_queries(value: str) -> str:
    url_pattern = re.compile(r"https?://[^\s<>\"']+")

    def replace(match):
        candidate = match.group(0)
        try:
            parsed = urlsplit(candidate)
            netloc = parsed.netloc
            if parsed.username is not None or parsed.password is not None:
                host = parsed.hostname or ""
                if ":" in host and not host.startswith("["):
                    host = f"[{host}]"
                netloc = f"{host}:{parsed.port}" if parsed.port else host
            query = [
                (key, "[REDACTED]" if key.lower() in _SECRET_QUERY else val)
                for key, val in parse_qsl(parsed.query, keep_blank_values=True)
            ]
            return urlunsplit((
                parsed.scheme, netloc, parsed.path, urlencode(query), parsed.fragment
            ))
        except ValueError:
            return candidate

    return url_pattern.sub(replace, value)


def redact(value):
    if isinstance(value, dict):
        return {
            key: "[REDACTED]" if str(key).lower().replace("-", "_") in {
                "authorization", "proxy_authorization", "cookie", "set_cookie",
                "api_key", "x_api_key", "password", "passwd", "secret",
                "client_secret", "private_key", "secret_key", "access_token",
                "refresh_token", "session", "session_token", "token", "jwt",
            } else redact(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact(item) for item in value)
    if isinstance(value, str):
        return redact_text(value)
    return value
