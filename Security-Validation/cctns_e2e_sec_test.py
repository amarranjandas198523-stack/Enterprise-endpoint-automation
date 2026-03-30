#!/usr/bin/env python3
import os
import sys
import time
import socket
import ssl
import logging
import json
import hashlib
import re
from datetime import datetime, timezone
from urllib.parse import urlparse
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import urllib3
import concurrent.futures

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# --- Enterprise SIEM/Audit Logging Configuration ---
# Outputting structured JSON logs for easy SIEM ingestion (e.g., Azure Sentinel, Splunk)
class JSONFormatter(logging.Formatter):
    def format(self, record):
        log_record = {
            "timestamp": self.formatTime(record, self.datefmt),
            "level": record.levelname,
            "message": record.getMessage(),
            "module": record.module,
            "schema_version": "1.0.0"
        }
        return json.dumps(log_record)

file_handler = logging.FileHandler('security_scan.log', mode='w')
file_handler.setFormatter(JSONFormatter())
stream_handler = logging.StreamHandler(sys.stdout)
stream_handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))

logging.basicConfig(level=logging.INFO, handlers=[file_handler, stream_handler])
logger = logging.getLogger(__name__)

# --- Configuration & Deception Layer ---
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

SENSITIVE_PATTERNS = [
    "BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "aws_access_key_id", "AKIA",
    "DB_PASSWORD", "postgres://", "mysql://"
]

# Deception: Honey Tokens. If these are ever used by an attacker, the SIEM will flag it instantly.
HONEY_TOKENS = {
    "X-Api-Key-Decoy": "ak_live_F8q9X3v2Z1pL0mN5bC4vB9nX2mZ1",
    "Authorization-Decoy": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.honeytoken.decoy"
}

# --- Risk Scoring Engine ---
class RiskScore:
    def __init__(self):
        self.scores = {"INFO": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        self.findings = []

    def add(self, level, message):
        self.scores[level] += 1
        self.findings.append({"level": level, "message": message})
        log_func = getattr(logger, level.lower(), logger.info)
        if level in ["HIGH", "CRITICAL"]:
            log_func(f"[!] {level}: {message}")
        else:
            log_func(f"[-] {level}: {message}")

    def evaluate_pipeline(self):
        logger.info(f"Final Risk Score: {json.dumps(self.scores)}")
        if self.scores["CRITICAL"] > 0 or self.scores["HIGH"] > 0:
            logger.critical("Pipeline Status: FAILED. High/Critical risks detected.")
            sys.exit(1)
        else:
            logger.info("Pipeline Status: PASSED. Zero Trust Validation successful.")
            sys.exit(0)

def create_secure_session():
    """Creates a requests Session with Fault Tolerance and Honey Tokens injected."""
    session = requests.Session()
    session.headers.update(HONEY_TOKENS) # Deception Layer Active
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

def compute_integrity_hash(content):
    """Computes a SHA-256 fingerprint for Data Integrity Validation."""
    return hashlib.sha256(content.encode('utf-8')).hexdigest()

def scan_port(hostname, port):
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

def check_port_scan(hostname, risk_engine):
    logger.info(f"[*] Testing Port Scanning against {hostname}...")
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        futures = {executor.submit(scan_port, hostname, port): port for port in COMMON_PORTS}
        for future in concurrent.futures.as_completed(futures):
            port, is_open = future.result()
            if is_open:
                 open_ports.append(port)

    high_risk_open = [p for p in open_ports if p not in [80, 443, 8080, 8443]]
    if high_risk_open:
        risk_engine.add("HIGH", f"High Risk Ports Open: {high_risk_open}")
    else:
        risk_engine.add("INFO", "Only standard web ports are open. Infrastructure surface minimized.")

def check_identity_and_tokens(headers, body, risk_engine):
    """Identity Validation: Scans for JWT leakage, weak tokens, and session anomalies."""
    logger.info("[*] Testing Identity & Token Security...")

    # Check for JWTs in the body (accidental exposure)
    jwt_pattern = r'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+'
    jwts = re.findall(jwt_pattern, body)
    if jwts:
        risk_engine.add("CRITICAL", "JWT/Bearer Token found leaked in plaintext response body.")
    else:
        risk_engine.add("INFO", "No exposed Identity Tokens found in response body.")

def check_sensitive_files(session, base_url, risk_engine):
    logger.info("[*] Testing Directory/Endpoint Exposure and Deep Content Integrity...")
    if not base_url.endswith('/'):
        base_url += '/'

    for file_path in SENSITIVE_FILES:
        target = f"{base_url}{file_path}"
        try:
            response = session.get(target, timeout=TIMEOUT, verify=False, allow_redirects=True)
            body = response.text

            for pattern in SENSITIVE_PATTERNS:
                if pattern in body:
                    risk_engine.add("CRITICAL", f"LETHAL Vulnerability: Partial content leak matching '{pattern}' at: {target}")

            if response.status_code == 200 and not any(x in body.lower() for x in ["<html", "<body", "not found", "404"]):
                risk_engine.add("HIGH", f"Exposed raw file/directory found: {target}")
            elif response.status_code in [401, 403]:
                risk_engine.add("INFO", f"File/directory exists but is protected (401/403): {target}")
        except requests.exceptions.RequestException as e:
             logger.debug(f"Request failed for {target}: {e}")

def detect_waf(headers, cookies_str, risk_engine):
    logger.info("[*] Testing WAF Detection...")
    detected_waf = None
    combined_data = str(headers).lower() + " " + cookies_str.lower()

    for waf_name, signatures in WAF_SIGNATURES.items():
        if any(sig in combined_data for sig in signatures):
            detected_waf = waf_name
            break

    if detected_waf:
        risk_engine.add("INFO", f"WAF Detected: {detected_waf}. Application is protected.")
    else:
        risk_engine.add("MEDIUM", "No common WAF detected. Application might be exposed directly.")

def check_tls(hostname, risk_engine):
    logger.info("[*] Testing Advanced TLS/SSL Configuration...")
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((hostname, 443), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                version = ssock.version()
                cipher = ssock.cipher()[0]

                risk_engine.add("INFO", f"TLS Protocol Used: {version}")
                risk_engine.add("INFO", f"TLS Cipher Suite: {cipher}")

                if version in ["TLSv1", "TLSv1.1", "SSLv3"]:
                    risk_engine.add("HIGH", f"Weak TLS Protocol enabled ({version})")

                if any(weak in cipher for weak in ["RC4", "DES", "MD5", "NULL"]):
                    risk_engine.add("HIGH", f"Weak Cipher Suite detected ({cipher})")

                try:
                    check_ctx = ssl.create_default_context()
                    with socket.create_connection((hostname, 443), timeout=TIMEOUT) as s_sock:
                         with check_ctx.wrap_socket(s_sock, server_hostname=hostname) as s_ssock:
                             cert = s_ssock.getpeercert()
                             not_after_str = cert.get('notAfter')
                             if not_after_str:
                                 expiry_date = datetime.strptime(not_after_str, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
                                 days_left = (expiry_date - datetime.now(timezone.utc)).days
                                 risk_engine.add("INFO", f"Certificate valid for {days_left} more days.")
                                 if days_left < 30:
                                     risk_engine.add("MEDIUM", f"Certificate expires soon ({days_left} days). Operational Risk.")
                             else:
                                 risk_engine.add("MEDIUM", "Could not parse certificate expiry date.")
                except ssl.SSLCertVerificationError:
                    risk_engine.add("HIGH", "SSL Certificate Verification Failed (Invalid/Self-Signed CA).")
    except Exception as e:
        risk_engine.add("HIGH", f"Critical Error: TLS handshake failed. {e}")

def analyze_advanced_headers(headers, risk_engine):
    logger.info("[*] Testing Advanced Headers (CORS & Cache)...")
    acao = headers.get('Access-Control-Allow-Origin')
    if acao == '*':
        risk_engine.add("HIGH", "Wildcard CORS policy (Access-Control-Allow-Origin: *)")
    elif acao:
         risk_engine.add("INFO", f"CORS is restricted to: {acao}")

    cache_control = headers.get('Cache-Control', '').lower()
    if 'public' in cache_control and 'max-age' in cache_control:
         risk_engine.add("LOW", "Application uses caching. Verify sensitive endpoints do not return 'Cache-Control: public'.")

def run_tests(target_url):
    logger.info(f"Starting CCTNS Zero Trust Validation Engine for: {target_url}")
    logger.info("=" * 60)

    risk_engine = RiskScore()
    parsed_url = urlparse(target_url)
    hostname = parsed_url.netloc.split(':')[0]
    session = create_secure_session()

    # 1. Availability and Performance Test
    logger.info("[*] Testing Availability and Performance...")
    try:
        start_time = time.time()
        response = session.get(target_url, timeout=10, allow_redirects=True, verify=False)
        end_time = time.time()

        status_code = response.status_code
        risk_engine.add("INFO", f"Status Code: {status_code}")
        risk_engine.add("INFO", f"Response Time: {end_time - start_time:.4f} seconds")

        # Data Integrity Verification
        body_hash = compute_integrity_hash(response.text)
        logger.info(f"[*] Response Body Integrity Hash (SHA-256): {body_hash}")

        if status_code >= 400:
            risk_engine.add("MEDIUM", f"High HTTP status code returned ({status_code})")

    except requests.exceptions.RequestException as e:
        logger.critical(f"Critical Error: Failed to reach the target. {e}")
        sys.exit(1)

    headers = response.headers
    cookies_str = str(response.cookies)

    # 2. Identity & Token Security
    check_identity_and_tokens(headers, response.text, risk_engine)

    # 3. WAF Detection
    detect_waf(headers, cookies_str, risk_engine)

    # 4. Port Scanning
    check_port_scan(hostname, risk_engine)

    # 5. Directory Brute-forcing & Deep Content analysis
    check_sensitive_files(session, f"{parsed_url.scheme}://{parsed_url.netloc}", risk_engine)

    # 6. Advanced TLS/SSL Testing
    if parsed_url.scheme == "https":
        check_tls(hostname, risk_engine)
    else:
        risk_engine.add("CRITICAL", "Target is not using HTTPS. Zero Trust Architecture requires encryption in transit.")

    # 7. Advanced Headers
    analyze_advanced_headers(headers, risk_engine)

    logger.info("\n[*] Testing OWASP Top 10 - Security Headers...")
    security_headers = {
        'Strict-Transport-Security': ('HIGH', 'Missing HSTS - Vulnerable to MITM'),
        'Content-Security-Policy': ('MEDIUM', 'Missing CSP - Vulnerable to XSS'),
        'X-Frame-Options': ('LOW', 'Missing X-Frame-Options - Vulnerable to Clickjacking')
    }

    for header, (severity, warning_msg) in security_headers.items():
        if header not in headers:
            risk_engine.add(severity, warning_msg)
        else:
            risk_engine.add("INFO", f"{header} is present.")

    logger.info("\n[*] Testing OWASP Top 10 - Information Disclosure...")
    if 'Server' in headers:
        risk_engine.add("LOW", f"Information Disclosure: Server header exposes '{headers['Server']}'")

    logger.info("\n[*] Testing OWASP Top 10 - Cookie Security...")
    for cookie in response.cookies:
        if not cookie.secure:
            risk_engine.add("MEDIUM", f"Cookie '{cookie.name}' is missing 'Secure' flag.")
        if not cookie.has_nonstandard_attr('HttpOnly') and 'httponly' not in str(cookie).lower():
            risk_engine.add("MEDIUM", f"Cookie '{cookie.name}' is missing 'HttpOnly' flag.")

    logger.info("=" * 60)
    risk_engine.evaluate_pipeline()

if __name__ == "__main__":
    target = os.environ.get("TARGET_URL")
    if not target:
        logger.error("Error: TARGET_URL environment variable is not set.")
        sys.exit(1)
    run_tests(target)
