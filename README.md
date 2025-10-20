# Cybersecurity Engineering Roadmap (WBD-Aligned)

Portfolio artifacts demonstrating SIEM/SOAR, EDR, vulnerability management (Brinqa-style), and cloud security.

## Highlights
- **SIEM/Log Correlation:** `day27_vuln_mgmt/siem_artifacts/filtered_results.txt` (IP aggregation + tuning)
- **SOAR Playbook:** `day27_vuln_mgmt/siem_artifacts/soar_playbook_ssh_bruteforce.md` (with Changelog)
- **Vuln Mgmt (Brinqa-style):** `day27_vuln_mgmt/step1_brinqa/brinqa_mapped_findings.md`
- **Endpoint Analytics (EDR):** `day29_endpoint_anomaly/edr_findings_report.md`
- **Cloud (AWS GuardDuty):** `day30_cloud_guardduty/cloud_findings_summary.md`
- **ATS Alignment:** `day27_vuln_mgmt/siem_artifacts/ATS_alignment_checklist.md`

## Folder Map
- `day27_vuln_mgmt/` → SIEM/SOAR + Brinqa mapping
- `day29_endpoint_anomaly/` → EDR findings
- `day30_cloud_guardduty/` → GuardDuty summary
- `wbd_portfolio/` → recruiter-facing notes, resume bullets

## How to Reproduce (local)
```bash
# example pipeline (manual SIEM emulation)
grep -Ei "failed password|authentication failure|invalid user" day27_vuln_mgmt/raw_data/metasploitable_syslog_sample.log \
 | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' \
 | grep -F -x -v -f day27_vuln_mgmt/siem_artifacts/ignore_ips.txt \
 | sort | uniq -c | sort -nr > day27_vuln_mgmt/siem_artifacts/filtered_results.txt

