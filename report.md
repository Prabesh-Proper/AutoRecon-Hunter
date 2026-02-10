# AutoRecon Hunter Report
- Target: `https://example.com/`
- Time (UTC): `2026-02-10T16:10:45Z`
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
