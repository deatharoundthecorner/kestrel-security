from __future__ import annotations

import platform
import re
from urllib.parse import quote, unquote, urlsplit


_REFERENCE = re.compile(r"keyring://([^/\s]+)/([^\s\"']+)")


def _secure_keyring():
    import keyring

    backend = keyring.get_keyring()
    module = type(backend).__module__.lower()
    secure_modules = {
        "windows": ("keyring.backends.windows",),
        "darwin": ("keyring.backends.macos",),
        "linux": ("keyring.backends.secretservice", "keyring.backends.kwallet"),
    }
    permitted = secure_modules.get(platform.system().lower(), ())
    if not any(module.startswith(name) for name in permitted):
        raise RuntimeError(
            "No supported OS credential vault is available; configure Windows Credential "
            "Manager, macOS Keychain, or a Linux Secret Service/KWallet backend."
        )
    return keyring


def credential_reference(service: str, account: str) -> str:
    if not service or not account:
        raise ValueError("service and account must be non-empty")
    return f"keyring://{quote(service, safe='')}/{quote(account, safe='')}"


def store_credential(service: str, account: str, secret: str) -> None:
    if not secret:
        raise ValueError("secret must be non-empty")
    _secure_keyring().set_password(service, account, secret)


def delete_credential(service: str, account: str) -> None:
    _secure_keyring().delete_password(service, account)


def resolve_secret(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme != "keyring":
        return value
    service = unquote(parsed.netloc)
    account = unquote(parsed.path.lstrip("/"))
    if not service or not account or parsed.query or parsed.fragment:
        raise ValueError("invalid keyring credential reference")
    secret = _secure_keyring().get_password(service, account)
    if secret is None:
        raise ValueError(f"credential not found in OS vault: {service}/{account}")
    return secret


def resolve_secrets(value):
    if isinstance(value, str):
        if value.startswith("keyring://"):
            return resolve_secret(value)

        def substitute(match):
            return resolve_secret(match.group(0))

        return _REFERENCE.sub(substitute, value)
    if isinstance(value, dict):
        return {key: resolve_secrets(item) for key, item in value.items()}
    if isinstance(value, list):
        return [resolve_secrets(item) for item in value]
    return value
