import requests
import urllib3
import time
from datetime import datetime
from colorama import Fore, Style, init
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, urlencode, parse_qs

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
init(autoreset=True)

# ─── Scanner Configuration ────────────────────────────────

class ScanConfig:
    TIMEOUT = 10
    DELAY = 0.5
    MAX_RETRIES = 3
    USER_AGENTS = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Safari/537.36",
        "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0"
    ]

# ─── Finding Class ────────────────────────────────────────

class Finding:
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"

    def __init__(self, title, severity, description,
                 evidence, url, remediation, vuln_type):
        self.title       = title
        self.severity    = severity
        self.description = description
        self.evidence    = evidence
        self.url         = url
        self.remediation = remediation
        self.vuln_type   = vuln_type
        self.timestamp   = str(datetime.now())

    def to_dict(self):
        return {
            "title":       self.title,
            "severity":    self.severity,
            "description": self.description,
            "evidence":    self.evidence,
            "url":         self.url,
            "remediation": self.remediation,
            "vuln_type":   self.vuln_type,
            "timestamp":   self.timestamp
        }

# ─── HTTP Client ──────────────────────────────────────────

class HTTPClient:

    def __init__(self, target_url, cookies=None, headers=None):
        self.target_url = target_url
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers.update({
            "User-Agent": ScanConfig.USER_AGENTS[0],
            "Accept": "text/html,application/xhtml+xml,*/*",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection": "keep-alive"
        })
        if cookies:
            self.session.cookies.update(cookies)
        if headers:
            self.session.headers.update(headers)

    def get(self, url, params=None, timeout=None):
        try:
            time.sleep(ScanConfig.DELAY)
            response = self.session.get(
                url,
                params=params,
                timeout=timeout or ScanConfig.TIMEOUT,
                allow_redirects=True
            )
            return response
        except requests.exceptions.SSLError:
            try:
                return self.session.get(
                    url.replace("https://", "http://"),
                    params=params,
                    timeout=timeout or ScanConfig.TIMEOUT
                )
            except:
                return None
        except:
            return None

    def post(self, url, data=None, timeout=None):
        try:
            time.sleep(ScanConfig.DELAY)
            response = self.session.post(
                url,
                data=data,
                timeout=timeout or ScanConfig.TIMEOUT,
                allow_redirects=True
            )
            return response
        except:
            return None

# ─── URL Utilities ────────────────────────────────────────

def normalize_url(url):
    if not url.startswith("http"):
        url = "https://" + url
    return url.rstrip("/")

def get_base_url(url):
    parsed = urlparse(url)
    return parsed.scheme + "://" + parsed.netloc

def extract_forms(html, base_url):
    soup = BeautifulSoup(html, "html.parser")
    forms = []
    for form in soup.find_all("form"):
        form_data = {
            "action": urljoin(base_url, form.get("action", "")),
            "method": form.get("method", "get").lower(),
            "inputs": []
        }
        for inp in form.find_all(["input", "textarea", "select"]):
            form_data["inputs"].append({
                "name": inp.get("name", ""),
                "type": inp.get("type", "text"),
                "value": inp.get("value", "test")
            })
        forms.append(form_data)
    return forms

def extract_links(html, base_url):
    soup = BeautifulSoup(html, "html.parser")
    links = set()
    for a in soup.find_all("a", href=True):
        href = a["href"]
        full_url = urljoin(base_url, href)
        if get_base_url(full_url) == get_base_url(base_url):
            links.add(full_url)
    return list(links)

def extract_params(url):
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    return {k: v[0] for k, v in params.items()}

# ─── Print Helpers ────────────────────────────────────────

def print_banner():
    print(Fore.RED + """
╔══════════════════════════════════════════════════╗
║         VULNSCAN — Advanced Web Scanner          ║
║         For authorized testing only              ║
╚══════════════════════════════════════════════════╝
    """)

def print_finding(finding):
    colors = {
        Finding.CRITICAL: Fore.RED,
        Finding.HIGH:     Fore.RED,
        Finding.MEDIUM:   Fore.YELLOW,
        Finding.LOW:      Fore.CYAN,
        Finding.INFO:     Fore.WHITE
    }
    color = colors.get(finding.severity, Fore.WHITE)
    print(color + "\n[" + finding.severity + "] " + finding.title)
    print(Fore.WHITE + "  URL:      " + finding.url)
    print(Fore.WHITE + "  Evidence: " + finding.evidence[:100])

def print_status(message, status="info"):
    icons = {
        "info":    Fore.CYAN    + "[*] ",
        "success": Fore.GREEN   + "[+] ",
        "fail":    Fore.RED     + "[-] ",
        "warning": Fore.YELLOW  + "[!] "
    }
    print(icons.get(status, "[*] ") + Fore.WHITE + message)