# Brinqa-style Mapped Findings

## Summary
Data source: ~/day27_vuln_mgmt/raw_data/metasploitable_syslog_sample.log
Extraction pipeline: grep -> grep -Eo IP -> uniq -c -> filter ignore list

## Findings (example)
| ID | Service/Log | IP | Count | Severity (est CVSS) | Recommended Remediation |
|----|-------------|----|-------|---------------------|-------------------------|
| F-001 | sshd auth logs | 192.168.56.101 | 1 | Low/Informational | Monitor; no immediate action |
| F-002 | sshd auth logs | 192.168.56.102 | 1 | Low/Informational | Monitor; add to watchlist |

## Remediation Plan (sample)
1. Triage → verify source and owner.
2. If repeated attempts exceed threshold (>=5/min), block via fail2ban and open incident ticket.
3. Create remediation ticket with owner and SLA.

