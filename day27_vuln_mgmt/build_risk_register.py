#!/usr/bin/env python3
import sys
from pathlib import Path
import pandas as pd

# input CSV (first arg) or default path
in_csv = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.home()/ "day27_vuln_mgmt/raw_data/nessus_byhost_2025-10-04.csv"
if not in_csv.exists():
    print("Input CSV not found:", in_csv)
    sys.exit(1)

df = pd.read_csv(in_csv, dtype=str, keep_default_na=False).fillna("")

# normalize column mapping
cols_lower = {c.lower().strip(): c for c in df.columns}

def pick(*cands):
    for c in cands:
        if c.lower() in cols_lower:
            return df[cols_lower[c.lower()]]
    return pd.Series([""]*len(df))

# pick CVSS field (prefer v3/v4 -> v2 -> generic cvss)
cvss_candidates = [
    "cvss v4.0 base score","cvss v3.0 base score","cvss v2.0 base score","cvss"
]
cvss_series = None
for cand in cvss_candidates:
    if cand in cols_lower:
        cvss_series = pd.to_numeric(df[cols_lower[cand]], errors='coerce').fillna(0.0)
        break
if cvss_series is None:
    cvss_series = pd.Series([0.0]*len(df))

host = pick("Host","host","hostname","Host IP")
plugin = pick("Name","Plugin","plugin","Plugin Name","plugin name")
cves = pick("CVE","cve","cves")
severity = pick("Risk","Severity","risk","severity")
solution = pick("Solution","solution")
plugin_output = pick("Plugin Output","plugin output","plugin_output","Plugin Output")

register = pd.DataFrame({
    "Asset": host,
    "IP Address": host,
    "Vulnerability (Title)": plugin,
    "CVE": cves,
    "CVSS_Base": cvss_series,
    "Severity": severity,
    "Exploit Available": plugin_output,
    "Asset Criticality": "Medium",   # default, edit later in Excel
    "Recommended Fix": solution,
    "Notes": plugin_output
})

# numeric risk score using default criticality
def weight(c):
    return 1.5 if str(c).strip().lower()=="high" else (1.0 if str(c).strip().lower()=="medium" else 0.5)

register["Risk_Score"] = register.apply(lambda r: float(r["CVSS_Base"]) * weight(r["Asset Criticality"]), axis=1)

register_sorted = register.sort_values(by="Risk_Score", ascending=False).reset_index(drop=True)
out_xlsx = Path.home()/ "day27_vuln_mgmt" / "vuln_risk_register.xlsx"
out_top10 = Path.home()/ "day27_vuln_mgmt" / "top10_risks.csv"

# attempt to write xlsx; if openpyxl missing, fall back to CSV
try:
    with pd.ExcelWriter(out_xlsx, engine="openpyxl") as writer:
        register_sorted.to_excel(writer, sheet_name="Risk Register", index=False)
        register_sorted.head(10).to_excel(writer, sheet_name="Top10", index=False)
        summary = {
            "Metric":["Total Findings","Unique Assets","Top Risk Score"],
            "Value":[len(register_sorted), register_sorted["Asset"].nunique(), float(register_sorted["Risk_Score"].max() or 0)]
        }
        pd.DataFrame(summary).to_excel(writer, sheet_name="Summary", index=False)
    print("Wrote XLSX:", out_xlsx)
except Exception as e:
    csv_fallback = Path.home()/ "day27_vuln_mgmt" / "vuln_risk_register.csv"
    register_sorted.to_csv(csv_fallback, index=False)
    print("openpyxl or Xlsx write failed, wrote CSV fallback:", csv_fallback)
    print("Error:", e)

# always write top10 CSV
register_sorted.head(10).to_csv(out_top10, index=False)
print("Wrote Top10 CSV:", out_top10)
