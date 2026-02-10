# 🔍 AutoRecon Hunter

**Safe, Ethical Web Security Recon Tool** – Perform authorized reconnaissance on websites without any exploits or brute-forcing. Ideal for penetration testers, developers, and security enthusiasts who want to identify common misconfigurations and vulnerabilities passively.

⚠️ **Important:** Use only on systems you own or have explicit written permission to test. This tool is designed for ethical hacking and security auditing only.

## ✨ Features

- 🌐 **Reads Websites Safely:** Fetches and analyzes web pages without aggressive scanning.
- 🔧 **Detects Misconfigurations:** Identifies missing security headers, technology disclosures, and CORS issues.
- 📁 **Finds Sensitive File Exposure:** Checks for exposed files like `.env`, `.git/config`, backups, etc., using lightweight HEAD requests.
- 📂 **Detects Open Directory Listings:** Scans common directories for unintended file exposure.
- 🛡️ **Passive SQLi Indicators:** Flags potential SQL injection risks via error leaks and parameter patterns (no injection payloads).
- 🔑 **Scans for Exposed Secrets:** Searches HTML/JS for API keys, tokens, and private keys using regex patterns.
- 📊 **Clean Reports:** Generates Markdown and JSON reports with a risk score (0-10 scale).
- 🚀 **Bounded & Safe:** Limited crawling, no fuzzing, no storms – keeps it ethical and portfolio-friendly.

### What It Does Safely ✅
- Reads website content
- Finds misconfigurations
- Detects sensitive file exposure (via HEAD/GET, no brute force)
- Detects open directory listing
- Flags possible SQLi risk only via passive indicators (error leaks / parameter patterns) — no injection payloads
- Scans HTML/JS for exposed API keys / secrets patterns
- Outputs a clean report + risk score

### What It Doesn't Do ❌
- No brute forcing
- No login bypass
- No exploit payloads
- No fuzzing storms / crawling whole site

## 🛠️ Installation

1. **Install Python 3:** Ensure you have Python 3.6+ installed.
2. **Install Dependencies:**
   ```bash
   pip install requests
   ```
3. **Download the Script:** Save `autorecon_hunter.py` to your local directory.

## 🚀 Usage

Run the tool with a target URL. You **must** include `--i-own-this` to confirm authorization.

```bash
python autorecon_hunter.py https://example.com --i-own-this
```

### Options
- `--timeout TIMEOUT`: Request timeout in seconds (default: 10)
- `--max-bytes MAX_BYTES`: Max bytes to download per URL (default: 250,000)
- `--json-out FILE`: Write JSON report to this file
- `--md-out FILE`: Write Markdown report to this file
- `--i-own-this`: **Required** – Confirm you own/have permission to test the target

### Example Commands
- Basic scan:
  ```bash
  python autorecon_hunter.py https://example.com --i-own-this
  ```
- Save reports:
  ```bash
  python autorecon_hunter.py https://example.com --i-own-this --json-out report.json --md-out report.md
  ```

## 📋 Sample Output

```
# AutoRecon Hunter Report
- Target: `https://example.com/`
- Time (UTC): `2023-10-01T12:00:00Z`
- Meta: `{"http_status": "200", "final_url": "https://example.com/", "content_type": "text/html"}`
- Risk Score: **3.5/10**

## Findings
### 1. [MEDIUM] Missing recommended security headers
- URL: `https://example.com/`
- Category: `misconfiguration`
- Evidence: Missing: content-security-policy, strict-transport-security, x-content-type-options, referrer-policy
- Fix: Add appropriate security headers (CSP, HSTS on HTTPS, X-Content-Type-Options, Referrer-Policy).

### 2. [LOW] Technology disclosure via headers
- URL: `https://example.com/`
- Category: `misconfiguration`
- Evidence: Server: 'cloudflare', X-Powered-By: ''
- Fix: Consider minimizing server fingerprinting headers (where appropriate).
```

## ⚠️ Disclaimer

This tool is for educational and authorized security testing purposes only. Unauthorized use on systems you do not own or have permission to test is illegal and unethical. The authors are not responsible for any misuse.

- Always obtain written permission before scanning any website.
- Respect robots.txt and rate limits.
- Use responsibly to build secure applications.

## 🤝 Contributing

Feel free to submit issues or pull requests for improvements. Keep it safe and ethical!

## 📄 License

This project is open-source. Use at your own risk. You can modify it as your work.
