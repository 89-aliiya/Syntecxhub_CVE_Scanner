# Syntecxhub CVE Scanner

A lightweight Python vulnerability scanner built for the Syntecxhub Cyber Security Internship (Task 4, Project 1).

## What it does
1. Scans a list of ports on a target host
2. Grabs the service banner (banner grabbing / service detection)
3. Extracts the software name and version using regex
4. Queries the NVD (National Vulnerability Database) API for possible CVE matches
5. Generates a report (`report.txt`) with CVE IDs, CVSS scores and severity

## How to run
1. Install Python 3 and the requests library: `pip install requests`
2. (Optional, for testing) Start the local fake server: `python fake_server.py`
3. Run the scanner: `python scanner.py`

## Files
- `scanner.py` - the scanner
- `fake_server.py` - a local test server that sends a fake OpenSSH banner
- `report.txt` - sample report

## Sample result
Detected `OpenSSH 7.2p2` and found 2 possible matches
(CVE-2016-3115 - MEDIUM 6.4, CVE-2015-8325 - HIGH 7.8).

## Triage basics
Not every match is a real vulnerability. Triage means deciding what to fix first:
1. **Verify the match.** Keyword search can return CVEs that do not apply to the exact version. Read the CVE details and affected versions.
2. **Check severity.** Use the CVSS score: Low (0.1-3.9), Medium (4.0-6.9), High (7.0-8.9), Critical (9.0-10.0).
3. **Check exposure.** Is the service reachable from the internet? Is the vulnerable feature enabled?
4. **Prioritize.** Fix Critical/High and exposed services first.
5. **Fix.** Update the software or apply the vendor patch, then re-scan.

## Responsible disclosure
If you find a real vulnerability:
- Only test systems you own or have written permission to test.
- Do not exploit it or access other people's data.
- Report it privately to the owner or vendor (security contact, security.txt or a bug bounty program).
- Give them reasonable time to fix it before sharing details publicly.
- Never publish exploit details for an unpatched issue.

## Limitations
- Matches are keyword-based, so false positives are possible.
- Only banner-based detection; services that do not send a banner are not identified.
- NVD API rate limits apply.

## Disclaimer
For educational use only. Scan only systems you own or are authorized to test.