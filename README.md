# VulnScan 🔍

An advanced web vulnerability scanner built in Python.
For authorized security testing only.

## Features

### Reconnaissance
- Technology fingerprinting
- Security header analysis (7 headers)
- Cookie security analysis
- SSL/TLS certificate checking
- Server version disclosure detection
- Information disclosure detection

### Vulnerability Testing
- SQL Injection (17 payloads, URL + forms)
- XSS Reflected (12 payloads, URL + forms)
- Open Redirect testing
- Command Injection detection
- Sensitive file exposure (30 paths)

### Reporting
- Professional HTML report with dark theme
- Severity scoring (CRITICAL/HIGH/MEDIUM/LOW/INFO)
- Evidence capture for each finding
- Remediation advice for every vulnerability
- JSON export for integration

## Files
- scanner.py  — main entry point
- core.py     — HTTP client and utilities
- recon.py    — reconnaissance module
- vulns.py    — vulnerability testing engine
- reporter.py — HTML and JSON report generator

## How to Run
pip install requests beautifulsoup4 colorama urllib3
python scanner.py

## Legal Warning
Only scan targets you own or have explicit written
permission to test. Unauthorized scanning is illegal.

## Built By
ashardrach — cybersecurity student building
professional security tools.