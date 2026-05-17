import ssl
import socket
import requests
from datetime import datetime
from core import Finding, HTTPClient, print_status, get_base_url
from urllib.parse import urlparse

# ─── Security Headers ─────────────────────────────────────

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "severity": Finding.MEDIUM,
        "description": "HSTS header missing. Site vulnerable to SSL stripping attacks.",
        "remediation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"
    },
    "X-Frame-Options": {
        "severity": Finding.MEDIUM,
        "description": "Clickjacking protection missing.",
        "remediation": "Add: X-Frame-Options: DENY or SAMEORIGIN"
    },
    "X-Content-Type-Options": {
        "severity": Finding.LOW,
        "description": "MIME sniffing protection missing.",
        "remediation": "Add: X-Content-Type-Options: nosniff"
    },
    "Content-Security-Policy": {
        "severity": Finding.MEDIUM,
        "description": "No CSP header. XSS attacks easier to exploit.",
        "remediation": "Implement a Content-Security-Policy header"
    },
    "X-XSS-Protection": {
        "severity": Finding.LOW,
        "description": "XSS filter header missing.",
        "remediation": "Add: X-XSS-Protection: 1; mode=block"
    },
    "Referrer-Policy": {
        "severity": Finding.LOW,
        "description": "Referrer policy not set.",
        "remediation": "Add: Referrer-Policy: strict-origin-when-cross-origin"
    },
    "Permissions-Policy": {
        "severity": Finding.LOW,
        "description": "Permissions policy not configured.",
        "remediation": "Add Permissions-Policy header to restrict browser features"
    }
}

# ─── Technology Fingerprinting ────────────────────────────

TECH_SIGNATURES = {
    "WordPress":   ["wp-content", "wp-includes", "wordpress"],
    "Joomla":      ["joomla", "/components/com_"],
    "Drupal":      ["drupal", "sites/default"],
    "Laravel":     ["laravel", "XSRF-TOKEN"],
    "Django":      ["csrfmiddlewaretoken", "django"],
    "PHP":         ["php", ".php", "X-Powered-By: PHP"],
    "ASP.NET":     ["__VIEWSTATE", "aspnet", ".aspx"],
    "jQuery":      ["jquery"],
    "Bootstrap":   ["bootstrap"],
    "Apache":      ["Apache", "apache"],
    "Nginx":       ["nginx", "Nginx"],
    "IIS":         ["IIS", "Microsoft-IIS"],
    "Cloudflare":  ["cloudflare", "cf-ray"],
}

# ─── Cookie Analysis ──────────────────────────────────────

def analyze_cookies(response, url):
    findings = []
    for cookie in response.cookies:
        if not cookie.has_nonstandard_attr("HttpOnly"):
            findings.append(Finding(
                title="Cookie Missing HttpOnly Flag: " + cookie.name,
                severity=Finding.MEDIUM,
                description="Cookie accessible via JavaScript. XSS can steal it.",
                evidence="Cookie: " + cookie.name + " (no HttpOnly)",
                url=url,
                remediation="Set HttpOnly flag on all sensitive cookies.",
                vuln_type="Cookie Security"
            ))
        if not cookie.secure:
            findings.append(Finding(
                title="Cookie Missing Secure Flag: " + cookie.name,
                severity=Finding.MEDIUM,
                description="Cookie transmitted over HTTP. Can be intercepted.",
                evidence="Cookie: " + cookie.name + " (no Secure flag)",
                url=url,
                remediation="Set Secure flag on all cookies.",
                vuln_type="Cookie Security"
            ))
    return findings

# ─── SSL Analysis ─────────────────────────────────────────

def check_ssl(url):
    findings = []
    parsed = urlparse(url)
    hostname = parsed.netloc.split(":")[0]

    if not url.startswith("https"):
        findings.append(Finding(
            title="No HTTPS",
            severity=Finding.HIGH,
            description="Site not using HTTPS. All traffic is unencrypted.",
            evidence="URL uses HTTP: " + url,
            url=url,
            remediation="Install SSL certificate and redirect all HTTP to HTTPS.",
            vuln_type="SSL/TLS"
        ))
        return findings

    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(
            socket.socket(), server_hostname=hostname
        ) as s:
            s.settimeout(5)
            s.connect((hostname, 443))
            cert = s.getpeercert()
            expire_date = datetime.strptime(
                cert["notAfter"], "%b %d %H:%M:%S %Y %Z"
            )
            days_left = (expire_date - datetime.now()).days
            if days_left < 30:
                findings.append(Finding(
                    title="SSL Certificate Expiring Soon",
                    severity=Finding.MEDIUM,
                    description="SSL cert expires in " + str(days_left) + " days.",
                    evidence="Expires: " + str(expire_date),
                    url=url,
                    remediation="Renew SSL certificate immediately.",
                    vuln_type="SSL/TLS"
                ))
    except ssl.SSLError as e:
        findings.append(Finding(
            title="SSL Certificate Error",
            severity=Finding.HIGH,
            description="SSL error: " + str(e),
            evidence=str(e),
            url=url,
            remediation="Fix SSL certificate configuration.",
            vuln_type="SSL/TLS"
        ))
    except:
        pass

    return findings

# ─── Main Recon ───────────────────────────────────────────

def run_recon(url, client):
    findings = []
    print_status("Starting reconnaissance...", "info")

    response = client.get(url)
    if not response:
        print_status("Could not connect to target.", "fail")
        return findings, {}

    tech_found = []
    html = response.text.lower()
    headers_str = str(response.headers).lower()

    for tech, signatures in TECH_SIGNATURES.items():
        for sig in signatures:
            if sig.lower() in html or sig.lower() in headers_str:
                if tech not in tech_found:
                    tech_found.append(tech)
                break

    print_status("Technologies detected: " + ", ".join(tech_found)
                 if tech_found else "None detected", "info")

    print_status("Analyzing security headers...", "info")
    missing_headers = []
    for header, info in SECURITY_HEADERS.items():
        if header not in response.headers:
            missing_headers.append(header)
            findings.append(Finding(
                title="Missing Security Header: " + header,
                severity=info["severity"],
                description=info["description"],
                evidence="Header '" + header + "' not present in response.",
                url=url,
                remediation=info["remediation"],
                vuln_type="Security Headers"
            ))

    if missing_headers:
        print_status("Missing headers: " + str(len(missing_headers)), "warning")
    else:
        print_status("All security headers present.", "success")

    print_status("Analyzing cookies...", "info")
    cookie_findings = analyze_cookies(response, url)
    findings.extend(cookie_findings)
    if cookie_findings:
        print_status("Cookie issues found: " + str(len(cookie_findings)), "warning")

    print_status("Checking SSL/TLS...", "info")
    ssl_findings = check_ssl(url)
    findings.extend(ssl_findings)

    server = response.headers.get("Server", "")
    powered_by = response.headers.get("X-Powered-By", "")

    if server:
        findings.append(Finding(
            title="Server Version Disclosure",
            severity=Finding.LOW,
            description="Server header reveals software version.",
            evidence="Server: " + server,
            url=url,
            remediation="Remove or obscure the Server header.",
            vuln_type="Information Disclosure"
        ))
        print_status("Server header: " + server, "warning")

    if powered_by:
        findings.append(Finding(
            title="Technology Version Disclosure",
            severity=Finding.LOW,
            description="X-Powered-By reveals backend technology.",
            evidence="X-Powered-By: " + powered_by,
            url=url,
            remediation="Remove X-Powered-By header.",
            vuln_type="Information Disclosure"
        ))

    target_info = {
        "url": url,
        "status_code": response.status_code,
        "server": server,
        "powered_by": powered_by,
        "technologies": tech_found,
        "missing_headers": missing_headers,
        "content_length": len(response.content)
    }

    print_status("Recon complete. Found " +
                 str(len(findings)) + " issues.", "success")
    return findings, target_info