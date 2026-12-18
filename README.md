# Linkora

**Stop. Scan. Stay Safe.**

Linkora is a full-stack consumer cybersecurity web application built to help everyday internet users identify phishing links, suspicious QR-code destinations, fraudulent emails, and unsafe websites.

---

## Four Core Scanners

1. **URL Scanner**
   - Normalizes and validates HTTP/HTTPS URLs.
   - Detects deceptive `@` userinfo tricks, raw IP hostnames, IDN homoglyph spoofing, unusual ports, excessive subdomains, brand impersonation, and shortened links.
   - Performs SSRF-protected redirect inspection before evaluating final destinations.
   - Queries Google Web Risk, VirusTotal, and abuse.ch URLhaus on the server.

2. **QR Code Scanner**
   - Supports QR image uploads (up to 5MB) and live camera scanning using `jsqr` locally in the browser.
   - Displays the decoded destination clearly before any action is taken and never auto-opens links.
   - Submits decoded destinations through the backend URL threat engine.

3. **Email Phishing Checker**
   - Accepts pasted email text or `.eml` file uploads (up to 2MB).
   - Inspects sender display-name spoofing, `Reply-To` mismatches, urgency/social-engineering cues, risky attachment types, embedded links, and original SPF/DKIM/DMARC headers when present.
   - Runs extracted links through the URL threat detection engine and uses Gemini for supplementary language cue analysis when available.

4. **Website & Domain Inspector**
   - Checks domain registration age via ICANN RDAP, DNS records (`MX`, `SPF`, `DMARC`, `NS`), HTTPS/TLS certificate status, and safe redirect behavior.
   - Evaluates domain reputation and hosting IP reputation (strictly on resolved public IPs) using Google Web Risk, VirusTotal, URLhaus, and AbuseIPDB.

---

## Verdict Categories

Every scan produces one of four plain-English assessments:

- **`MALICIOUS`**: Reliable evidence of malicious activity was found.
- **`SUSPICIOUS`**: Warning indicators or concerning evidence were observed.
- **`LIKELY SAFE`**: Available checks found no significant threat indicators.
- **`UNABLE TO VERIFY`**: Insufficient evidence, unavailable verification services, or failed checks.

Every report includes:
1. Overall security assessment
2. Main findings (distinguishing confirmed threat intelligence from heuristic observations)
3. Why the result was produced
4. Recommended next action
5. Clear explanation of any verification limitations

---

## Setup & Installation

### 1. Install Dependencies
```bash
npm install
```

### 2. Configure Environment Variables
Copy `.env.example` to `.env` (or configure secrets in your hosting platform):
```bash
cp .env.example .env
```

Required / supported server-side environment variables:
- `GOOGLE_WEB_RISK_API_KEY`: Google Web Risk Lookup API key
- `VIRUSTOTAL_API_KEY`: VirusTotal v3 API key
- `URLHAUS_AUTH_KEY`: abuse.ch URLhaus Auth-Key
- `ABUSEIPDB_API_KEY`: AbuseIPDB API v2 key
- `GEMINI_API_KEY`: Gemini API key for supplementary explanations
- `DATABASE_URL` *(optional)*: PostgreSQL connection string (e.g., Neon PostgreSQL) for optional registered user accounts and saved scan summaries. Guest scanning works without a database.

### 3. Database Setup (Optional PostgreSQL)
If `DATABASE_URL` is configured, the backend automatically runs `migrations/001_initial_schema.sql`-compatible table initialization on startup. You can also apply `migrations/001_initial_schema.sql` directly to your PostgreSQL database.

### 4. Run Locally
```bash
# Development server (Express + Vite on port 3000)
npm run dev

# Run automated tests
npm test

# Type-check
npm run lint

# Build & run production server
npm run build
npm start
```

---

## Security & Privacy Architecture

- **Server-Side Secrets Only:** All threat-intelligence API keys and Gemini keys are read exclusively on the backend and never sent to the browser.
- **SSRF Prevention:** Hostnames and every redirect hop are resolved and validated against loopback, RFC 1918 private networks, link-local, carrier-grade NAT, and cloud metadata (`169.254.169.254`) ranges prior to network requests.
- **Rate Limiting:** Built-in sliding-window rate limits protect scan and authentication routes.
- **Privacy-Conscious Persistence:** Only scan IDs, scan types, timestamps, sanitized target references, verdicts, and summarized findings are persisted (never full raw emails, sensitive URL tokens, or uploaded QR images).
