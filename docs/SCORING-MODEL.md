# Sentinel scoring model

Sentinel uses deterministic, explainable URL-pattern heuristics. It is a triage aid, not a malware verdict. Indicators are weighted and capped at 100.

| Pattern | Points |
|---|---:|
| HTTP transport | 7 |
| IP-literal host | 20 |
| Embedded user information | 22 |
| Punycode host | 18 |
| Known URL shortener | 12 |
| Possible brand lookalike | 17 |
| Credential/account language | Up to 12 |
| Redirect parameter | 8 |
| Executable/script extension | 10 |
| Deep subdomain structure | 7 |
| Long hostname | 5 |

Severity bands: Low 0–19; Guarded 20–44; High 45–69; Critical 70–100. False positives and false negatives are expected. HTTPS is not a trust signal. Root-domain extraction uses a limited suffix list, not a complete Public Suffix List. Enrichment failures do not indicate safety or maliciousness.