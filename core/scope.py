from urllib.parse import urlparse
import ipaddress
import socket

class ScopeError(ValueError):
    pass

def normalize_target(value: str) -> str:
    value = value.strip()
    if not value:
        raise ScopeError("Target is empty")
    if "://" not in value:
        value = "https://" + value
    p = urlparse(value)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ScopeError("Use a valid http(s) URL or hostname")
    if p.username or p.password:
        raise ScopeError("Credentials in target URLs are not allowed")
    return value.rstrip("/")

def host_of(url: str) -> str:
    return urlparse(url).hostname or ""

def validate_scope(target: str, allowed: list[str]) -> None:
    host = host_of(target).lower().rstrip(".")
    if not allowed:
        raise ScopeError("No authorized targets configured in config/scope.json")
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
            pass
    raise ScopeError(f"{host} is not in the configured allowlist")
