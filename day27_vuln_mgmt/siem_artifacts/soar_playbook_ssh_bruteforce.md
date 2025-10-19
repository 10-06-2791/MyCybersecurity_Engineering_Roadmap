# SOAR Playbook: SSH Brute Force — Basic Flow

## Objective
Detect SSH brute-force via aggregated failed auth attempts and automate response.

## Detection
- Query: `failed password OR authentication failure OR invalid user` from auth logs
- Pre-filter: exclude known internal IPs (~/siem_artifacts/ignore_ips.txt) using literal matching
- Aggregate: group by src IP and minute (HH:MM)
- Trigger: if attempts >= 5 within one minute

## Enrichment
- Geo-IP lookup (if public IP)
- Reverse DNS
- Lookup in internal asset inventory
- Check for recent vulnerability/compromise indicators (last 24h)

## Actions
1. Tier 1 (automated)
   - Add IP to blocklist (temp) via `fail2ban` or iptables
   - Create incident ticket (include log lines, counts, first seen, last seen)
   - Notify SOC channel (summary + playbook link)
2. Tier 2 (human)
   - Confirm attacker activity vs false positive
   - Perform host forensic snapshot (if attacker confirmed)
   - Escalate to Incident Response if lateral movement or persistence found

## Playbook Parameters
- threshold: 5
- ban_time: 86400 (24h)
- ignore_list: ~/siem_artifacts/ignore_ips.txt
- alert_output: ~/day27_vuln_mgmt/siem_artifacts/alerts_over_threshold.txt

## Notes & Tuning
- Start with threshold=5/min; if noise, increase to 10/min or require multiple signals.
- Use literal matching for ignore file to avoid substring exclusions.

---

## Changelog
- 2025-10-19 09:19 EDT — kali: Initial tuning pass. Added literal ignore list (grep -F -x), corrected pipeline (extract IPs → then filter), baseline threshold=5/min. Created artifacts: filtered_results.txt, ATS_alignment_checklist.md, brinqa_mapped_findings.md.
  - Added per-minute burst logic; hook for fail2ban/iptables blocking.
