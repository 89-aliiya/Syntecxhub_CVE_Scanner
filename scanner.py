import socket
import re
import requests

def grab_banner(host, port):
    try:
        s = socket.socket()
        s.settimeout(1)
        s.connect((host, port))
        banner = s.recv(1024).decode(errors="ignore").strip()
        s.close()
        return banner
    except Exception:
        return None

def parse_banner(banner):
    match = re.search(r"([A-Za-z]+)[_/ ](\d+(?:\.\d+)+(?:p\d+)?)", banner)
    if match:
        return match.group(1), match.group(2)
    return None, None

def lookup_cves(software, version):
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    params = {"keywordSearch": f"{software} {version}", "resultsPerPage": 5}
    try:
        r = requests.get(url, params=params, timeout=20)
        r.raise_for_status()
        data = r.json()
    except Exception as e:
        print("   NVD error:", e)
        return []

    results = []
    for item in data.get("vulnerabilities", []):
        cve = item["cve"]
        score, severity = "N/A", "N/A"
        metrics = cve.get("metrics", {})
        if "cvssMetricV31" in metrics:
            d = metrics["cvssMetricV31"][0]["cvssData"]
            score, severity = d["baseScore"], d["baseSeverity"]
        results.append({
            "id": cve["id"],
            "score": score,
            "severity": severity,
            "desc": cve["descriptions"][0]["value"][:120],
        })
    return results

from datetime import datetime

host = "127.0.0.1"
ports = [21, 22, 25, 80, 443, 2222]

lines = []
lines.append("VULNERABILITY / CVE SCAN REPORT")
lines.append(f"Target: {host}")
lines.append(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
lines.append("=" * 60)

total = 0
for port in ports:
    banner = grab_banner(host, port)
    if not banner:
        continue
    software, version = parse_banner(banner)
    lines.append(f"\nPort {port} OPEN")
    lines.append(f"Banner: {banner}")
    lines.append(f"Detected: {software} {version}")
    if software:
        cves = lookup_cves(software, version)
        if not cves:
            lines.append("  No possible CVE matches found.")
        for c in cves:
            total += 1
            lines.append(f"  [{c['severity']} {c['score']}] {c['id']} - {c['desc']}...")

lines.append("\n" + "=" * 60)
lines.append(f"Total possible matches: {total}")
lines.append("Note: matches are keyword-based. Verify each CVE manually.")

report = "\n".join(lines)
print(report)
with open("report.txt", "w", encoding="utf-8") as f:
    f.write(report)
print("\nReport saved: report.txt")