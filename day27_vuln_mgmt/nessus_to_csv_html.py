#!/usr/bin/env python3
"""
nessus_to_csv_html.py
Usage:
  python3 nessus_to_csv_html.py input_report.nessus output.csv output.html
Produces a CSV of findings and a simple HTML summary table.
"""
import sys
import xml.etree.ElementTree as ET
import csv
from html import escape

if len(sys.argv) < 4:
    print("Usage: python3 nessus_to_csv_html.py input.nessus output.csv output.html")
    sys.exit(1)

input_file, out_csv, out_html = sys.argv[1], sys.argv[2], sys.argv[3]

try:
    tree = ET.parse(input_file)
    root = tree.getroot()
except Exception as e:
    print(f"Error parsing XML: {e}")
    sys.exit(2)

rows = []
# Find Report -> ReportHost -> ReportItem
for report in root.findall('.//Report'):
    for host in report.findall('ReportHost'):
        host_name = host.get('name', '')
        for item in host.findall('ReportItem'):
            plugin_id = item.get('pluginID','')
            plugin_name = item.get('pluginName','').strip()
            port = item.get('port','')
            protocol = item.get('protocol','')
            severity = item.get('severity','')  # 0-4 numeric severity
            # Try to find CVSS tags
            cvss = ''
            cvss_tag = item.find('cvss_base_score')
            if cvss_tag is not None and cvss_tag.text:
                cvss = cvss_tag.text.strip()
            # CVE list
            cves = []
            for cve in item.findall('cve'):
                if cve.text:
                    cves.append(cve.text.strip())
            desc = item.findtext('description','').strip()
            solution = item.findtext('solution','').strip()
            see_also = ';'.join([sa.text.strip() for sa in item.findall('see_also') if sa.text])
            rows.append({
                'host': host_name,
                'port': port,
                'protocol': protocol,
                'plugin_id': plugin_id,
                'plugin_name': plugin_name,
                'severity': severity,
                'cvss': cvss,
                'cves': ';'.join(cves),
                'description': desc,
                'solution': solution,
                'see_also': see_also
            })

# Write CSV
fieldnames = ['host','port','protocol','plugin_id','plugin_name','severity','cvss','cves','description','solution','see_also']
with open(out_csv, 'w', newline='', encoding='utf-8') as f:
    writer = csv.DictWriter(f, fieldnames=fieldnames)
    writer.writeheader()
    for r in rows:
        writer.writerow(r)

# Write a basic HTML summary (top findings sorted by severity & cvss)
def sort_key(r):
    try:
        return (int(r.get('severity') or 0), float(r.get('cvss') or 0.0))
    except:
        return (int(r.get('severity') or 0), 0.0)

rows_sorted = sorted(rows, key=sort_key, reverse=True)
top = rows_sorted[:200]

with open(out_html, 'w', encoding='utf-8') as h:
    h.write('<html><head><meta charset="utf-8"><title>Nessus Summary</title></head><body>')
    h.write('<h2>Nessus Findings Summary</h2>')
    h.write('<table border="1" cellpadding="4" cellspacing="0">')
    h.write('<tr><th>Host</th><th>Port</th><th>Proto</th><th>Plugin</th><th>Severity</th><th>CVSS</th><th>CVE(s)</th><th>Solution</th></tr>')
    for r in top:
        h.write('<tr>')
        h.write(f"<td>{escape(r['host'])}</td>")
        h.write(f"<td>{escape(r['port'])}</td>")
        h.write(f"<td>{escape(r['protocol'])}</td>")
        h.write(f"<td>{escape(r['plugin_name'])} ({escape(r['plugin_id'])})</td>")
        h.write(f"<td>{escape(r['severity'])}</td>")
        h.write(f"<td>{escape(r['cvss'])}</td>")
        h.write(f"<td>{escape(r['cves'])}</td>")
        h.write(f"<td>{escape((r['solution'][:300] + '...') if len(r['solution'])>300 else r['solution'])}</td>")
        h.write('</tr>')
    h.write('</table></body></html>')

print(f"Wrote CSV: {out_csv}")
print(f"Wrote HTML: {out_html}")
