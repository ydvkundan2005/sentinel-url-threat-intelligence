# Sentinel — URL Threat Intelligence Workbench

A privacy-aware phishing URL triage console for SOC Analyst workflows. It combines local URL parsing and explainable heuristics with optional public DNS, RDAP registration and IP/ASN context. The submitted destination is never opened, crawled, executed or downloaded.

## Capabilities
- URL triage: scheme, hostname, estimated root domain, port, path, query and user-info.
- Explainable risk scoring for IP-literal hosts, shorteners, punycode, likely brand impersonation, redirects, encoded delimiters, executable extensions and credential language.
- Optional DNS (A, AAAA, MX, NS, TXT, CAA), RDAP registration and public IP/ASN enrichment.
- Case identifiers, session history, analyst notes, JSON/CSV/Markdown reports.
- Manual VirusTotal, Google Safe Browsing and URLhaus investigation pivots.
- Dark/light responsive analyst console and local-only mode.

## Technology
HTML5, CSS3, JavaScript ES modules, Fetch API, Google Public DNS JSON API, RDAP.org, ipwho.is, Node.js built-in test runner and GitHub Actions.

## Run locally
No npm dependencies or build step are required. Serve the files over HTTP because the application uses ES modules.

```bash
git clone https://github.com/ydvkundan2005/sentinel-url-threat-intelligence.git
cd sentinel-url-threat-intelligence
python3 -m http.server 5500
```

Open http://localhost:5500.

## Test
Requires Node.js 20 or later.

```bash
node --test tests/*.test.mjs
```

## Safety and limitations
The score is a transparent heuristic, not a machine-learning prediction or confirmed threat verdict. A low score does not prove safety; HTTPS does not prove legitimacy. Live enrichment contacts public DNS, RDAP and IP metadata services, never the submitted website. Turn off live enrichment for local-only analysis. Review false-positive risks and corroborate results with trusted internal telemetry and reputation sources.

See [SCORING-MODEL.md](docs/SCORING-MODEL.md), [SOC-PLAYBOOK.md](docs/SOC-PLAYBOOK.md) and [THREAT-MODEL.md](docs/THREAT-MODEL.md).

## License
MIT.
