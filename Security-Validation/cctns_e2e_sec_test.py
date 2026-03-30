#!/usr/bin/env python3
import os
import sys
import time
import socket
import ssl
from urllib.parse import urlparse
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def check_tls(hostname):
    print("\n[*] Testing TLS/SSL Configuration...")
    context = ssl.create_default_context()
    issues = 0
    try:
        with socket.create_connection((hostname, 443), timeout=5) as sock:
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

def run_tests(target_url):
    print(f"Starting E2E Security & Availability Test for: {target_url}")
    print("=" * 60)

    issues_found = 0
    parsed_url = urlparse(target_url)
    hostname = parsed_url.netloc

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

    # 2. TLS/SSL Testing
    if parsed_url.scheme == "https":
        issues_found += check_tls(hostname)
    else:
        print("\n[!] Warning: Target is not using HTTPS. Skipping TLS tests and marking as issue.")
        issues_found += 1

    print("\n[*] Testing OWASP Top 10 - Security Headers...")
    headers = response.headers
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
                # Note: `requests` CookieJar doesn't perfectly expose HttpOnly sometimes, but this is a best effort check.
                if 'httponly' not in str(cookie).lower():
                     print(f"    [!] Vulnerability Found: Cookie '{cookie.name}' is missing 'HttpOnly' flag.")
                     issues_found += 1
            if not cookie.has_nonstandard_attr('SameSite'):
                print(f"    [!] Vulnerability Found: Cookie '{cookie.name}' is missing 'SameSite' attribute.")
                issues_found += 1

    print("=" * 60)
    if issues_found > 0:
        print(f"Total Security/Availability Issues Found: {issues_found}")
        print("CI/CD Pipeline failing to enforce 'ultra strong' security requirements.")
        sys.exit(1)
    else:
        print("All tests passed! Application is hardened, available, and performs well.")
        sys.exit(0)

if __name__ == "__main__":
    target = os.environ.get("TARGET_URL")
    if not target:
        print("Error: TARGET_URL environment variable is not set.")
        sys.exit(1)

    run_tests(target)
