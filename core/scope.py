
from urllib.parse import urlparse
import ipaddress


class ScopeError(ValueError):
    pass


def normalize_target(value: str) -> str:
    value = value.strip()

    if not value:
        raise ScopeError("Target is empty")

    if "://" not in value:
        value = "https://" + value

    parsed = urlparse(value)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ScopeError("Use a valid http(s) URL or hostname")

    if parsed.username or parsed.password:
        raise ScopeError("Credentials in target URLs are not allowed")

    return value.rstrip("/")


def host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower().rstrip(".")


def validate_scope(target: str, allowed: list[str] | None = None) -> None:
    host = host_of(target)

    if not host:
        raise ScopeError("Invalid target hostname")

    if not allowed:
        raise ScopeError(
            "No authorized targets configured. "
            "External scanning requires explicit authorization."
        )

    for entry in allowed:
        entry = entry.lower().strip().rstrip(".")

        if not entry:
            continue

        if host == entry or host.endswith("." + entry):
            return

        try:
            target_ip = ipaddress.ip_address(host)
            allowed_ip = ipaddress.ip_address(entry)

            if target_ip == allowed_ip:
                return
        except ValueError:
            continue

    raise ScopeError(f"{host} is not in the configured allowlist")
