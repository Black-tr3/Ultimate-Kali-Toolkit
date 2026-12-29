import argparse, json, sys
from pathlib import Path
from core.scope import normalize_target, validate_scope, ScopeError, host_of
from core.report import save_report
from modules.dns_audit import audit_dns
from modules.web_audit import audit_web, inspect_tls
from modules.nmap_integration import run_nmap

BANNER = r"""
 _   _ _ _   _                  _       _  __     _ _
| | | | | |_(_)_ __ ___   __ _| |_ ___| |/ /__ _| (_)
| | | | | __| | '_ ` _ \ / _` | __/ _ \ ' // _` | | |
| |_| | | |_| | | | | | | (_| | ||  __/ . \ (_| | | |
 \___/|_|\__|_|_| |_| |_|\__,_|\__\___|_|\_\__,_|_|_|
                 ULTIMATE KALI TOOLKIT v7.0
                         by Black-tr3
                    github.com/Black-tr3
"""
def load_scope():
    path = Path("config/scope.json")
    if not path.exists():
        raise ScopeError("Missing config/scope.json. Copy scope.example.json to scope.json and add authorized hosts.")
    data = json.loads(path.read_text(encoding="utf-8"))
    return data.get("allowed_targets", [])

def main():
    print(BANNER)
    parser = argparse.ArgumentParser(description="Authorized, non-destructive security assessment toolkit")
    parser.add_argument("-t", "--target", help="Target URL or hostname")
    parser.add_argument("--nmap", action="store_true", help="Run optional conservative Nmap service discovery")
    parser.add_argument("--out", default="reports", help="Report output directory")
    args = parser.parse_args()
    target_in = args.target or input("Target URL/domain (authorized only): ").strip()
    try:
        target = normalize_target(target_in)
        allowed = load_scope()
        validate_scope(target, allowed)
    except (ScopeError, json.JSONDecodeError) as exc:
        print(f"[!] Scope/config error: {exc}")
        sys.exit(2)
    host = host_of(target)
    print(f"[*] In-scope target: {target}")
    results = []
    results.extend(audit_dns(host))
    results.extend(audit_web(target))
    results.extend(inspect_tls(target))
    results.extend(run_nmap(host, enabled=args.nmap))
    json_path, html_path = save_report(target, results, args.out)
    print(f"[+] Completed. Findings: {len(results)}")
    print(f"[+] JSON report: {json_path}")
    print(f"[+] HTML report: {html_path}")
    print("[!] Review and manually validate every finding; this tool does not prove exploitability.")
