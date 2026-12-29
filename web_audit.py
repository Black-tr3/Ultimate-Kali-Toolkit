import http.client, socket, ssl
from urllib.parse import urlparse

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Missing HSTS on HTTPS response",
    "Content-Security-Policy": "Missing Content Security Policy",
    "X-Content-Type-Options": "Missing X-Content-Type-Options",
    "Referrer-Policy": "Missing Referrer-Policy",
    "Permissions-Policy": "Missing Permissions-Policy",
}

def _request(url: str, timeout: int = 8):
    p = urlparse(url)
    port = p.port or (443 if p.scheme == "https" else 80)
    path = p.path or "/"
    if p.query:
        path += "?" + p.query
    if p.scheme == "https":
        conn = http.client.HTTPSConnection(p.hostname, port, timeout=timeout,
                                           context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(p.hostname, port, timeout=timeout)
    conn.request("GET", path, headers={"User-Agent":"Ultimate-Kali-Toolkit/7.0 (authorized-audit)"})
    response = conn.getresponse()
    headers = {k.lower(): v for k, v in response.getheaders()}
    body = response.read(256_000)
    status = response.status
    conn.close()
    return status, headers, body

def audit_web(url: str) -> list[dict]:
    findings = []
    try:
        status, headers, body = _request(url)
        findings.append({"check":"HTTP response","severity":"Info","status":"Observed",
                         "details":f"HTTP status {status}"})
        for header, description in SECURITY_HEADERS.items():
            if header.lower() not in headers and (header != "Strict-Transport-Security" or url.startswith("https://")):
                findings.append({"check":header,"severity":"Low","status":"Review",
                                 "details":description})
        server = headers.get("server")
        if server:
            findings.append({"check":"Server banner","severity":"Info","status":"Observed",
                             "details":f"Server header exposed: {server[:120]}"})
        if b"wp-content" in body.lower() or b"wp-includes" in body.lower():
            findings.append({"check":"CMS fingerprint","severity":"Info","status":"Possible WordPress",
                             "details":"WordPress-related paths found in homepage response; verify manually."})
        elif b"joomla" in body.lower():
            findings.append({"check":"CMS fingerprint","severity":"Info","status":"Possible Joomla",
                             "details":"Joomla marker found in homepage response; verify manually."})
        elif b"drupal" in body.lower():
            findings.append({"check":"CMS fingerprint","severity":"Info","status":"Possible Drupal",
                             "details":"Drupal marker found in homepage response; verify manually."})
        cookie = headers.get("set-cookie", "")
        if cookie:
            for flag in ("secure", "httponly", "samesite"):
                if flag not in cookie.lower():
                    findings.append({"check":f"Cookie flag: {flag}","severity":"Low","status":"Review",
                                     "details":f"Set-Cookie response may be missing {flag}; inspect all cookies manually."})
    except (OSError, ssl.SSLError, socket.timeout, ValueError) as exc:
        findings.append({"check":"HTTP connectivity","severity":"Info","status":"Error",
                         "details":str(exc)})
    return findings

def inspect_tls(url: str) -> list[dict]:
    p = urlparse(url)
    if p.scheme != "https":
        return [{"check":"TLS certificate","severity":"Info","status":"Skipped",
                 "details":"Target URL is HTTP, not HTTPS."}]
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((p.hostname, p.port or 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=p.hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                expires = cert.get("notAfter", "unknown")
                issuer = dict(x[0] for x in cert.get("issuer", []))
                return [
                    {"check":"TLS certificate validation","severity":"Info","status":"Valid",
                     "details":f"Certificate accepted by system trust store; expires {expires}."},
                    {"check":"TLS cipher","severity":"Info","status":"Observed",
                     "details":f"{cipher[0]} / {cipher[1]} bits" if cipher else "Cipher unavailable."},
                    {"check":"Certificate issuer","severity":"Info","status":"Observed",
                     "details":str(issuer)[:300]},
                ]
    except Exception as exc:
        return [{"check":"TLS certificate validation","severity":"Medium","status":"Error",
                 "details":str(exc)}]
