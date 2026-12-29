import socket
def audit_dns(host: str) -> list[dict]:
    try:
        records = sorted({item[4][0] for item in socket.getaddrinfo(host, None)})
        return [{"check":"DNS resolution","severity":"Info","status":"Resolved",
                 "details":", ".join(records)}]
    except socket.gaierror as exc:
        return [{"check":"DNS resolution","severity":"Info","status":"Failed","details":str(exc)}]
