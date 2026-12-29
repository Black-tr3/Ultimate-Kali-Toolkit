
import argparse
import sys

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


def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="Authorized, non-destructive security assessment toolkit"
    )

    parser.add_argument("-t", "--target", help="Authorized target URL or hostname")
    parser.add_argument(
        "--nmap",
        action="store_true",
        help="Run optional conservative Nmap service discovery"
    )
    parser.add_argument(
        "--out",
        default="reports",
        help="Report output directory"
    )

    args = parser.parse_args()

    target_in = args.target or input(
        "Target URL/domain (authorized only): "
    ).strip()

    try:
        target = normalize_target(target_in)
    except ScopeError as exc:
        print(f"[!] Invalid target: {exc}")
        sys.exit(2)

    host = host_of(target)

    # External scanning requires explicit authorization.
    # No scope.json file is loaded or required here.
    print(f"[*] Target selected: {target}")
    print("[!] Confirm that you own this target or have written permission to assess it.")

    confirmation = input("Do you have authorization? (yes/no): ").strip().lower()

    if confirmation not in ("yes", "y"):
        print("[!] Assessment cancelled.")
        sys.exit(2)

    results = []

    try:
        results.extend(audit_dns(host))
        results.extend(audit_web(target))
        results.extend(inspect_tls(target))
        results.extend(run_nmap(host, enabled=args.nmap))

        json_path, html_path = save_report(target, results, args.out)

    except KeyboardInterrupt:
        print("\n[!] Assessment interrupted.")
        sys.exit(130)
    except Exception as exc:
        print(f"[!] Assessment error: {exc}")
        sys.exit(1)

    print(f"[+] Completed. Findings: {len(results)}")
    print(f"[+] JSON report: {json_path}")
    print(f"[+] HTML report: {html_path}")
    print("[!] Manually validate every finding.")


if __name__ == "__main__":
    main()
