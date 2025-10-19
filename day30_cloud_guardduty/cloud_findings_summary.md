# Cloud (AWS GuardDuty) Findings

## Detector / Scope
- Account: <account-id>    Region: us-east-1
- Detector ID: <detector-id>

## Findings (examples)
| Time (UTC) | Type | Resource | Severity | Summary | Recommended Action |
|------------|------|----------|----------|---------|--------------------|
| — | — | — | — | — | — |

## Notes
- Export commands:
  # FID=$(aws guardduty list-findings --detector-id $DET --region us-east-1 --query 'FindingIds[0]' --output text)
  # aws guardduty get-findings --detector-id $DET --finding-ids "$FID" --region us-east-1 > finding_1.json
