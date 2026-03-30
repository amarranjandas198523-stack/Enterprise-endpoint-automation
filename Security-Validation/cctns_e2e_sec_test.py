#!/usr/bin/env python3
import os
import sys
import time
import socket
import ssl
from urllib.parse import urlparse
import requests
import urllib3
import concurrent.futures

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Configuration for Passive Scanner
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
    print(f"\n[*] Testing Port Scanning against {hostname}...")
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        futures = {executor.submit(scan_port, hostname, port): port for port in COMMON_PORTS}
        for future in concurrent.futures.as_completed(futures):
            port, is_open = future.result()
            if is_open:
                 open_ports.append(port)
                 print(f"    [!] Port Open: {port}")
    # Do not fail pipeline for standard web ports
    high_risk_open = [p for p in open_ports if p not in [80, 443, 8080, 8443]]
    if not open_ports:
        print("    [+] No common high-risk ports found open.")
    elif not high_risk_open:
        print("    [+] Only standard web ports (80/443/8080/8443) are open. No high-risk ports detected.")
    else:
        print(f"    [!] High Risk Ports Open: {high_risk_open}")
    return len(high_risk_open)

def check_sensitive_files(base_url):
    """Checks for exposed sensitive files/directories."""
    print("\n[*] Testing Directory/Endpoint Exposure...")
    issues = 0
    # Ensure base_url ends with /
    if not base_url.endswith('/'):
        base_url += '/'

    for file_path in SENSITIVE_FILES:
        target = f"{base_url}{file_path}"
        try:
            # We don't want to follow redirects for sensitive files (often redirects to login)
            response = requests.get(target, timeout=TIMEOUT, verify=False, allow_redirects=False)
            if response.status_code == 200:
                print(f"    [!] High Vulnerability: Exposed file/directory found: {target}")
                issues += 1
            elif response.status_code in [401, 403]:
                print(f"    [~] Info: File/directory exists but is protected (401/403): {target}")
        except requests.exceptions.RequestException:
             pass
    return issues

def detect_waf(headers, cookies_str):
    """Attempts to detect WAF presence based on headers and cookies."""
    print("\n[*] Testing WAF Detection...")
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
        print(f"    [+] WAF Detected: {detected_waf}. Application is protected.")
    else:
        print("    [!] Warning: No common WAF detected. Application might be exposed directly.")

def check_tls(hostname):
    print("\n[*] Testing TLS/SSL Configuration...")
    context = ssl.create_default_context()
    issues = 0
    try:
        with socket.create_connection((hostname, 443), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                version = ssock.version()
                print(f"    [+] TLS Protocol Used: {version}")
                if version in ["TLSv1", "TLSv1.1"]:
                    print(f"    [!] Vulnerability Found: Weak TLS Protocol enabled ({version})")
                    issues += 1
                cert = ssock.getpeercert()
                print("    [+] SSL Certificate is valid and properly signed.")
    except Exception as e:
        print(f"    [!] Critical Error: TLS handshake failed. {e}")
        issues += 1
    return issues

def analyze_advanced_headers(headers):
    """Analyzes advanced headers like CORS and Cache Poisoning indicators."""
    print("\n[*] Testing Advanced Headers (CORS & Cache)...")
    issues = 0

    # CORS
    acao = headers.get('Access-Control-Allow-Origin')
    if acao == '*':
        print("    [!] High Vulnerability: Wildcard CORS policy (Access-Control-Allow-Origin: *)")
        issues += 1
    elif acao:
         print(f"    [~] Info: CORS is restricted to: {acao}")

    # Cache Control (Looking for aggressive caching on dynamic content, hard to verify passively, but we check headers)
    cache_control = headers.get('Cache-Control', '').lower()
    if 'public' in cache_control and 'max-age' in cache_control:
         print("    [~] Info: Application uses caching. Ensure sensitive endpoints (e.g., /api/user) do not return 'Cache-Control: public'.")

    return issues

def run_tests(target_url):
    print(f"Starting Advanced Reconnaissance & Passive Scanner for: {target_url}")
    print("=" * 60)

    issues_found = 0
    parsed_url = urlparse(target_url)
    hostname = parsed_url.netloc
    if ':' in hostname:
        hostname = hostname.split(':')[0]

    # 1. Availability and Performance Test
    print("[*] Testing Availability and Performance...")
    try:
        start_time = time.time()
        response = requests.get(target_url, timeout=10, allow_redirects=True, verify=False)
        end_time = time.time()

        response_time = end_time - start_time
        status_code = response.status_code

        print(f"    Status Code: {status_code}")
        print(f"    Response Time: {response_time:.4f} seconds")

        if status_code >= 400:
            print(f"    [!] Error: High HTTP status code returned ({status_code})")
            issues_found += 1

        if response_time > 3.0:
            print(f"    [!] Warning: High response time (>3.0s)")

    except requests.exceptions.RequestException as e:
        print(f"    [!] Critical Error: Failed to reach the target. {e}")
        sys.exit(1)

    headers = response.headers
    cookies_str = str(response.cookies)

    # 2. WAF Detection
    detect_waf(headers, cookies_str)

    # 3. Port Scanning
    issues_found += check_port_scan(hostname)

    # 4. Directory Brute-forcing
    issues_found += check_sensitive_files(f"{parsed_url.scheme}://{parsed_url.netloc}")

    # 5. TLS/SSL Testing
    if parsed_url.scheme == "https":
        issues_found += check_tls(hostname)
    else:
        print("\n[!] Warning: Target is not using HTTPS. Skipping TLS tests and marking as issue.")
        issues_found += 1

    # 6. Advanced Headers
    issues_found += analyze_advanced_headers(headers)

    print("\n[*] Testing OWASP Top 10 - Security Headers...")
    security_headers = {
        'Strict-Transport-Security': 'Missing HSTS - (A02:2021-Cryptographic Failures) Vulnerable to MITM',
        'Content-Security-Policy': 'Missing CSP - (A03:2021-Injection) Vulnerable to XSS',
        'X-Frame-Options': 'Missing X-Frame-Options - (A05:2021-Security Misconfiguration) Vulnerable to Clickjacking',
        'X-Content-Type-Options': 'Missing X-Content-Type-Options - Vulnerable to MIME sniffing',
        'Referrer-Policy': 'Missing Referrer-Policy - Potential data leakage in Referer header'
    }

    for header, warning_msg in security_headers.items():
        if header not in headers:
            print(f"    [!] Vulnerability Found: {warning_msg}")
            issues_found += 1
        else:
            print(f"    [+] {header} is present.")

    print("\n[*] Testing OWASP Top 10 - Information Disclosure...")
    if 'Server' in headers:
        print(f"    [!] Information Disclosure: Server header exposes '{headers['Server']}'")
        issues_found += 1
    if 'X-Powered-By' in headers:
        print(f"    [!] Information Disclosure: X-Powered-By header exposes '{headers['X-Powered-By']}'")
        issues_found += 1

    print("\n[*] Testing OWASP Top 10 - Cookie Security...")
    cookies = response.cookies
    if not cookies:
         print("    [~] No cookies set by the server on initial GET request.")
    else:
        for cookie in cookies:
            print(f"    Analyzing Cookie: {cookie.name}")
            if not cookie.secure:
                print(f"    [!] Vulnerability Found: Cookie '{cookie.name}' is missing 'Secure' flag.")
                issues_found += 1
            if not cookie.has_nonstandard_attr('HttpOnly'):
                if 'httponly' not in str(cookie).lower():
                     print(f"    [!] Vulnerability Found: Cookie '{cookie.name}' is missing 'HttpOnly' flag.")
                     issues_found += 1
            if not cookie.has_nonstandard_attr('SameSite'):
                print(f"    [!] Vulnerability Found: Cookie '{cookie.name}' is missing 'SameSite' attribute.")
                issues_found += 1

    print("=" * 60)
    if issues_found > 0:
        print(f"Total Security/Availability Issues Found: {issues_found}")
        print("Scanner completed. Issues found. Pipeline failing to enforce security requirements.")
        sys.exit(1)
    else:
        print("Scanner completed. All checks passed! Application is hardened.")
        sys.exit(0)

if __name__ == "__main__":
    target = os.environ.get("TARGET_URL")
    if not target:
        print("Error: TARGET_URL environment variable is not set.")
        sys.exit(1)

    run_tests(target)
