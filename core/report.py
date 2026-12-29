import json, html
from datetime import datetime, timezone
from pathlib import Path

def save_report(target: str, results: list[dict], out_dir: str = "reports") -> tuple[str, str]:
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    stem = f"assessment-{stamp}"
    payload = {
        "tool": "Ultimate Kali Toolkit",
        "version": "7.0.0",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "authorization_notice": "Run only against systems you own or are explicitly authorized to assess.",
        "findings": results,
    }
    jp = Path(out_dir) / f"{stem}.json"
    hp = Path(out_dir) / f"{stem}.html"
    jp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    rows = []
    for item in results:
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                html.escape(str(item.get("check",""))),
                html.escape(str(item.get("severity","Info"))),
                html.escape(str(item.get("status",""))),
                html.escape(str(item.get("details",""))),
            )
        )
    page = """<!doctype html><html><head><meta charset="utf-8"><title>Security Assessment</title>
<style>body{font:15px system-ui;margin:2rem;color:#20242b}table{border-collapse:collapse;width:100%}
th,td{border:1px solid #ddd;padding:.65rem;text-align:left}th{background:#f2f4f7}
code{overflow-wrap:anywhere}.note{padding:1rem;background:#fff4d6}</style></head><body>
<h1>Ultimate Kali Toolkit — Assessment Report</h1><p><b>Target:</b> <code>{}</code></p>
<p class="note">Authorized testing only. Findings are indicators and require manual validation.</p>
<table><thead><tr><th>Check</th><th>Severity</th><th>Status</th><th>Details</th></tr></thead>
<tbody>{}</tbody></table></body></html>""".format(html.escape(target), "".join(rows))
    hp.write_text(page, encoding="utf-8")
    return str(jp), str(hp)
