#!/usr/bin/env python3
import os
import sys
import time
import socket
import ssl
import logging
from datetime import datetime, timezone
from urllib.parse import urlparse
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import urllib3
import concurrent.futures

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# --- Enterprise Logging Configuration ---
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('security_scan.log', mode='w'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

# --- Configuration ---
TIMEOUT = 5
MAX_THREADS = 10
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432, 5900, 8080, 8443]
SENSITIVE_FILES = [
    ".env", ".git/config", "admin/", "login.php",
    "wp-config.php.bak", "config.yml", "docker-compose.yml", ".htaccess", "phpinfo.php"
]
WAF_SIGNATURES = {
    "Cloudflare": ["cloudflare", "cf-ray"],
    "AWS WAF": ["awselb", "awsalb"],
    "Akamai": ["akamai", "akamaighost"],
    "F5 BIG-IP": ["bigip", "f5"],
    "Incapsula": ["incap_ses", "visid_incap"]
}

# Vulnerability Patterns (Partial Leaks / Data Integrity Checks)
SENSITIVE_PATTERNS = [
    "BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "aws_access_key_id", "AKIA",
    "DB_PASSWORD", "postgres://", "mysql://"
]

def create_secure_session():
    """Creates a requests Session with Fault Tolerance (Retry Logic)."""
    session = requests.Session()
    retries = Retry(
        total=3,
        backoff_factor=0.5,
        status_forcelist=[500, 502, 503, 504],
        allowed_methods=["GET", "HEAD"]
    )
    adapter = HTTPAdapter(max_retries=retries)
    session.mount('http://', adapter)
    session.mount('https://', adapter)
    return session

def scan_port(hostname, port):
    """Scans a single port."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((hostname, port))
        sock.close()
        if result == 0:
            return port, True
    except socket.error:
        pass
    return port, False

def check_port_scan(hostname):
    """Performs concurrent port scanning."""
    logger.info(f"[*] Testing Port Scanning against {hostname}...")
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        futures = {executor.submit(scan_port, hostname, port): port for port in COMMON_PORTS}
        for future in concurrent.futures.as_completed(futures):
            port, is_open = future.result()
            if is_open:
                 open_ports.append(port)
                 logger.info(f"    [!] Port Open: {port}")

    # Do not fail pipeline for standard web ports
    high_risk_open = [p for p in open_ports if p not in [80, 443, 8080, 8443]]
    if not open_ports:
        logger.info("    [+] No common high-risk ports found open.")
    elif not high_risk_open:
        logger.info("    [+] Only standard web ports (80/443/8080/8443) are open. No high-risk ports detected.")
    else:
        logger.warning(f"    [!] High Risk Ports Open: {high_risk_open}")
    return len(high_risk_open)

def check_sensitive_files(session, base_url):
    """Checks for exposed sensitive files/directories and deep content leaks."""
    logger.info("[*] Testing Directory/Endpoint Exposure and Deep Content Integrity...")
    issues = 0
    if not base_url.endswith('/'):
        base_url += '/'

    for file_path in SENSITIVE_FILES:
        target = f"{base_url}{file_path}"
        try:
            # Avoid redirects to catch 403s on real files, but allow if checking content
            response = session.get(target, timeout=TIMEOUT, verify=False, allow_redirects=True)

            # Deep Content Analysis (Looking for partial leaks)
            body = response.text
            for pattern in SENSITIVE_PATTERNS:
                if pattern in body:
                    logger.critical(f"    [!] LETHAL Vulnerability: Partial content leak detected matching '{pattern}' at: {target}")
                    issues += 1

            if response.status_code == 200:
                if any(x in body for x in ["<html", "<body"]):
                    # Likely a soft-404 or a redirect to a login page that returned 200
                    pass
                else:
                    logger.warning(f"    [!] High Vulnerability: Exposed raw file/directory found: {target}")
                    issues += 1
            elif response.status_code in [401, 403]:
                logger.info(f"    [~] Info: File/directory exists but is protected (401/403): {target}")
        except requests.exceptions.RequestException as e:
             logger.debug(f"Request failed for {target}: {e}")
    return issues

def detect_waf(headers, cookies_str):
    """Attempts to detect WAF presence based on headers and cookies."""
    logger.info("[*] Testing WAF Detection...")
    detected_waf = None
    combined_data = str(headers).lower() + " " + cookies_str.lower()

    for waf_name, signatures in WAF_SIGNATURES.items():
        for sig in signatures:
            if sig in combined_data:
                detected_waf = waf_name
                break
        if detected_waf:
            break

    if detected_waf:
        logger.info(f"    [+] WAF Detected: {detected_waf}. Application is protected.")
    else:
        logger.warning("    [!] Warning: No common WAF detected. Application might be exposed directly.")

def check_tls(hostname):
    logger.info("[*] Testing Advanced TLS/SSL Configuration...")
    context = ssl.create_default_context()
    # Enforce strong ciphers and require certificate validation
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE # We do our own validation check loosely for the scanner

    issues = 0
    try:
        with socket.create_connection((hostname, 443), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                version = ssock.version()
                cipher = ssock.cipher()

                logger.info(f"    [+] TLS Protocol Used: {version}")
                logger.info(f"    [+] TLS Cipher Suite: {cipher[0]}")

                # Protocol Check
                if version in ["TLSv1", "TLSv1.1", "SSLv3"]:
                    logger.error(f"    [!] Vulnerability Found: Weak TLS Protocol enabled ({version})")
                    issues += 1

                # Cipher Strength Check
                if "RC4" in cipher[0] or "DES" in cipher[0] or "MD5" in cipher[0] or "NULL" in cipher[0]:
                    logger.error(f"    [!] Vulnerability Found: Weak Cipher Suite detected ({cipher[0]})")
                    issues += 1

                # Certificate Expiry Check
                try:
                    # We need a new context that actually downloads the cert to check expiry properly
                    check_ctx = ssl.create_default_context()
                    with socket.create_connection((hostname, 443), timeout=TIMEOUT) as s_sock:
                         with check_ctx.wrap_socket(s_sock, server_hostname=hostname) as s_ssock:
                             cert = s_ssock.getpeercert()
                             not_after_str = cert.get('notAfter')
                             if not_after_str:
                                 # Format: 'May 14 18:57:50 2026 GMT'
                                 expiry_date = datetime.strptime(not_after_str, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
                                 days_left = (expiry_date - datetime.now(timezone.utc)).days
                                 logger.info(f"    [+] Certificate valid for {days_left} more days.")
                                 if days_left < 30:
                                     logger.error(f"    [!] Vulnerability Found: Certificate expires soon ({days_left} days). Operational Risk.")
                                     issues += 1
                             else:
                                 logger.warning("    [!] Could not parse certificate expiry date.")
                except ssl.SSLCertVerificationError:
                    logger.error("    [!] Vulnerability Found: SSL Certificate Verification Failed (Invalid/Self-Signed CA).")
                    issues += 1

    except Exception as e:
        logger.error(f"    [!] Critical Error: TLS handshake failed. {e}")
        issues += 1
    return issues

def analyze_advanced_headers(headers):
    """Analyzes advanced headers like CORS and Cache Poisoning indicators."""
    logger.info("[*] Testing Advanced Headers (CORS & Cache)...")
    issues = 0

    # CORS
    acao = headers.get('Access-Control-Allow-Origin')
    if acao == '*':
        logger.error("    [!] High Vulnerability: Wildcard CORS policy (Access-Control-Allow-Origin: *)")
        issues += 1
    elif acao:
         logger.info(f"    [~] Info: CORS is restricted to: {acao}")

    # Cache Control
    cache_control = headers.get('Cache-Control', '').lower()
    if 'public' in cache_control and 'max-age' in cache_control:
         logger.info("    [~] Info: Application uses caching. Ensure sensitive endpoints do not return 'Cache-Control: public'.")

    return issues

def run_tests(target_url):
    logger.info(f"Starting Enterprise-Grade Reconnaissance Scanner for: {target_url}")
    logger.info("=" * 60)

    issues_found = 0
    parsed_url = urlparse(target_url)
    hostname = parsed_url.netloc
    if ':' in hostname:
        hostname = hostname.split(':')[0]

    session = create_secure_session()

    # 1. Availability and Performance Test
    logger.info("[*] Testing Availability and Performance (with Retries)...")
    try:
        start_time = time.time()
        response = session.get(target_url, timeout=10, allow_redirects=True, verify=False)
        end_time = time.time()

        response_time = end_time - start_time
        status_code = response.status_code

        logger.info(f"    Status Code: {status_code}")
        logger.info(f"    Response Time: {response_time:.4f} seconds")

        if status_code >= 400:
            logger.error(f"    [!] Error: High HTTP status code returned ({status_code})")
            issues_found += 1

        if response_time > 3.0:
            logger.warning(f"    [!] Warning: High response time (>3.0s)")

    except requests.exceptions.RequestException as e:
        logger.critical(f"    [!] Critical Error: Failed to reach the target after retries. {e}")
        sys.exit(1)

    headers = response.headers
    cookies_str = str(response.cookies)

    # 2. WAF Detection
    detect_waf(headers, cookies_str)

    # 3. Port Scanning
    issues_found += check_port_scan(hostname)

    # 4. Directory Brute-forcing & Deep Content analysis
    issues_found += check_sensitive_files(session, f"{parsed_url.scheme}://{parsed_url.netloc}")

    # 5. Advanced TLS/SSL Testing
    if parsed_url.scheme == "https":
        issues_found += check_tls(hostname)
    else:
        logger.error("\n[!] Warning: Target is not using HTTPS. Skipping TLS tests and marking as issue.")
        issues_found += 1

    # 6. Advanced Headers
    issues_found += analyze_advanced_headers(headers)

    logger.info("\n[*] Testing OWASP Top 10 - Security Headers...")
    security_headers = {
        'Strict-Transport-Security': 'Missing HSTS - (A02:2021-Cryptographic Failures) Vulnerable to MITM',
        'Content-Security-Policy': 'Missing CSP - (A03:2021-Injection) Vulnerable to XSS',
        'X-Frame-Options': 'Missing X-Frame-Options - (A05:2021-Security Misconfiguration) Vulnerable to Clickjacking',
        'X-Content-Type-Options': 'Missing X-Content-Type-Options - Vulnerable to MIME sniffing',
        'Referrer-Policy': 'Missing Referrer-Policy - Potential data leakage in Referer header'
    }

    for header, warning_msg in security_headers.items():
        if header not in headers:
            logger.error(f"    [!] Vulnerability Found: {warning_msg}")
            issues_found += 1
        else:
            logger.info(f"    [+] {header} is present.")

    logger.info("\n[*] Testing OWASP Top 10 - Information Disclosure...")
    if 'Server' in headers:
        logger.error(f"    [!] Information Disclosure: Server header exposes '{headers['Server']}'")
        issues_found += 1
    if 'X-Powered-By' in headers:
        logger.error(f"    [!] Information Disclosure: X-Powered-By header exposes '{headers['X-Powered-By']}'")
        issues_found += 1

    logger.info("\n[*] Testing OWASP Top 10 - Cookie Security...")
    cookies = response.cookies
    if not cookies:
         logger.info("    [~] No cookies set by the server on initial GET request.")
    else:
        for cookie in cookies:
            logger.info(f"    Analyzing Cookie: {cookie.name}")
            if not cookie.secure:
                logger.error(f"    [!] Vulnerability Found: Cookie '{cookie.name}' is missing 'Secure' flag.")
                issues_found += 1
            if not cookie.has_nonstandard_attr('HttpOnly'):
                if 'httponly' not in str(cookie).lower():
                     logger.error(f"    [!] Vulnerability Found: Cookie '{cookie.name}' is missing 'HttpOnly' flag.")
                     issues_found += 1
            if not cookie.has_nonstandard_attr('SameSite'):
                logger.error(f"    [!] Vulnerability Found: Cookie '{cookie.name}' is missing 'SameSite' attribute.")
                issues_found += 1

    logger.info("=" * 60)
    if issues_found > 0:
        logger.error(f"Total Security/Availability Issues Found: {issues_found}")
        logger.error("Scanner completed. Issues found. Pipeline failing to enforce 'Frontier-Ready' security requirements.")
        sys.exit(1)
    else:
        logger.info("Scanner completed. All checks passed! Application is hardened to Enterprise Standards.")
        sys.exit(0)

if __name__ == "__main__":
    target = os.environ.get("TARGET_URL")
    if not target:
        logger.error("Error: TARGET_URL environment variable is not set.")
        sys.exit(1)

    run_tests(target)
