# Ultimate Kali Toolkit v7.0

**Maintainer:** [Black-tr3](https://github.com/Black-tr3)  
**GitHub:** https://github.com/Black-tr3/Ultimate-Kali-Toolkit

A modular, scope-controlled starter framework for **authorized security assessments** on Kali Linux, Debian, Ubuntu, and Termux (Python 3).

> Use only on systems you own or where you have explicit written authorization. You are responsible for complying with local laws and the target owner's rules of engagement.

## Features

- Interactive CLI and command-line target input
- Mandatory target allowlist (`config/scope.json`)
- DNS resolution
- HTTP security-header review and basic CMS fingerprinting
- Cookie-flag indicators
- TLS certificate and negotiated-cipher inspection
- Optional conservative Nmap TCP service/version discovery
- HTML and JSON reports
- Python standard library only

## Not an exploit framework

This release intentionally does **not** include credential attacks, phishing, persistence, stealth/evasion, data extraction, destructive payloads, or automated exploitation. Header/cookie indicators and fingerprints are leads for manual validation, not proof of vulnerabilities.

## Installation

```bash
git clone https://github.com/Black-tr3/Ultimate-Kali-Toolkit.git
cd Ultimate-Kali-Toolkit
cp config/scope.example.json config/scope.json
```

Edit `config/scope.json` and list only authorized domains/IPs:

```json
{
  "allowed_targets": ["your-domain.example", "192.0.2.10"]
}
```

On Kali, optionally install Nmap:

```bash
sudo apt update
sudo apt install -y python3 nmap
```

No third-party Python packages are required.

## Run

```bash
python3 main.py
```

Or:

```bash
python3 main.py --target https://your-domain.example
```

Optional Nmap service discovery:

```bash
python3 main.py --target https://your-domain.example --nmap
```

Reports are saved under `reports/` as HTML and JSON.

## Scope behavior

The scanner refuses targets that are not in `config/scope.json`. A listed domain also permits its subdomains. Do not add broad domains or networks unless they are explicitly in scope. Keep `config/scope.json` private; do not commit private client scope to a public repository.

## GitHub publication

1. Create a new repository on GitHub named `Ultimate-Kali-Toolkit`.
2. Do not upload client scope files or scan reports.
3. In the project directory:

```bash
git init
git add .
git commit -m "Initial release: Ultimate Kali Toolkit v7.0"
git branch -M main
git remote add origin https://github.com/Black-tr3/Ultimate-Kali-Toolkit.git
git push -u origin main
```

## Roadmap

- Plugin interface and structured finding schema
- Optional Nuclei integration with strict template/rate controls
- Authenticated testing through user-provided test accounts in a lab
- Local lab profiles for OWASP Juice Shop and DVWA
- PDF export and richer remediation guidance
- Unit tests and CI workflow

## License

MIT. See [LICENSE](LICENSE).
