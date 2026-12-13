# SOC analyst playbook: suspicious URL triage

1. Preserve the original message, sender, timestamp, delivery channel and headers. Do not click or preview the link.
2. Run local Sentinel analysis first. Treat the score as prioritization, not a verdict.
3. Inspect hostname, registered-domain estimate, punycode, user-info, redirects, encoded delimiters and file extensions.
4. Use live enrichment only when policy permits sending the hostname/domain to public DNS/RDAP and public IP to the metadata provider.
5. Correlate with mail gateway, DNS resolver, proxy, endpoint and identity-provider telemetry. A URL alone cannot prove a click, download, credential submission or compromise.
6. Consider MITRE ATT&CK T1566.002 only when delivery evidence confirms a malicious link in an electronically delivered message.
7. Record evidence, timestamps, data sources, hypotheses and analyst notes. Escalate under organizational procedures.

References: [MITRE T1566.002](https://attack.mitre.org/techniques/T1566/002/), [DET0107](https://attack.mitre.org/detectionstrategies/DET0107/).