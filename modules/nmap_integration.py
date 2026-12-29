import shutil, subprocess
def run_nmap(host: str, enabled: bool = False) -> list[dict]:
    if not enabled:
        return [{"check":"Nmap","severity":"Info","status":"Skipped",
                 "details":"Optional scan disabled. Enable explicitly after confirming authorization."}]
    binary = shutil.which("nmap")
    if not binary:
        return [{"check":"Nmap","severity":"Info","status":"Unavailable","details":"Install nmap with your OS package manager."}]
    # Conservative service/version discovery; no NSE scripts, brute force, or exploit checks.
    cmd = [binary, "-sT", "-sV", "--version-light", "--top-ports", "100",
           "--host-timeout", "3m", "-T3", host]
    try:
        run = subprocess.run(cmd, capture_output=True, text=True, timeout=210, check=False)
        summary = (run.stdout + "\n" + run.stderr)[-12000:]
        return [{"check":"Nmap service discovery","severity":"Info","status":f"Exit {run.returncode}",
                 "details":summary or "No output"}]
    except subprocess.TimeoutExpired:
        return [{"check":"Nmap service discovery","severity":"Info","status":"Timed out","details":"Scan exceeded 210 seconds."}]
