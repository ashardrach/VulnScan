import sys
import os
from datetime import datetime
from colorama import Fore, init
from core import (HTTPClient, normalize_url, get_base_url,
                  extract_forms, extract_links,
                  print_banner, print_status, print_finding)
from recon import run_recon
from vulns import run_vuln_tests
from reporter import (generate_html_report,
                      generate_json_report, print_summary)

init(autoreset=True)

def get_scan_options():
    print(Fore.CYAN + "\nScan Type:")
    print("1. Quick Scan (recon + basic vuln check)")
    print("2. Full Scan (everything)")
    print("3. Recon Only")
    print("4. Vulnerability Scan Only")

    choice = input("\nEnter choice (1-4): ").strip()

    options = {
        "recon": choice in ["1", "2", "3"],
        "vulns": choice in ["1", "2", "4"],
        "full":  choice == "2"
    }
    return options

def run_scan(url, options, cookies=None):
    all_findings = []
    target_info = {}

    client = HTTPClient(url, cookies=cookies)

    response = client.get(url)
    if not response:
        print_status("Cannot connect to target: " + url, "fail")
        return [], {}

    html = response.text
    base_url = get_base_url(url)
    forms = extract_forms(html, url)

    print_status("Found " + str(len(forms)) + " forms on page.", "info")

    if options.get("recon"):
        print(Fore.CYAN + "\n[PHASE 1] Reconnaissance")
        print("-" * 40)
        recon_findings, target_info = run_recon(url, client)
        all_findings.extend(recon_findings)
        for f in recon_findings:
            print_finding(f)

    if options.get("vulns"):
        print(Fore.CYAN + "\n[PHASE 2] Vulnerability Testing")
        print("-" * 40)
        vuln_findings = run_vuln_tests(url, client, html, forms)
        all_findings.extend(vuln_findings)
        for f in vuln_findings:
            print_finding(f)

    return all_findings, target_info

def main():
    print_banner()

    print(Fore.YELLOW + "⚠️  For authorized testing only.\n")

    url = input("Enter target URL: ").strip()
    if not url:
        print("No URL provided.")
        sys.exit(1)

    url = normalize_url(url)
    print_status("Target: " + url, "info")

    cookies_input = input(
        "Session cookies (optional, press Enter to skip): "
    ).strip()
    cookies = {}
    if cookies_input:
        for pair in cookies_input.split(";"):
            if "=" in pair:
                k, v = pair.strip().split("=", 1)
                cookies[k.strip()] = v.strip()

    options = get_scan_options()

    print(Fore.CYAN + "\n" + "=" * 50)
    print(Fore.CYAN + "Starting scan: " + url)
    print(Fore.CYAN + "=" * 50)

    findings, target_info = run_scan(url, options, cookies)

    if not target_info:
        target_info = {"url": url}

    print_summary(findings)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    domain = url.replace("https://", "").replace(
        "http://", "").replace("/", "_").replace(".", "_")
    base_filename = "vuln_report_" + domain + "_" + timestamp

    generate_html_report(target_info, findings, base_filename + ".html")
    generate_json_report(target_info, findings, base_filename + ".json")

    print(Fore.GREEN + "\n[+] Scan complete.")
    print(Fore.GREEN + "[+] Open " + base_filename +
          ".html in your browser to view the report.")

main()