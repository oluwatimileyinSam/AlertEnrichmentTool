import argparse
import base64
import ipaddress
import os
import re
import time

import requests
from dotenv import load_dotenv

load_dotenv()
api_key = os.getenv("ABUSEIPDB_KEY")
vt_key = os.getenv("VT_API_KEY")

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
VT_BASE = "https://www.virustotal.com/api/v3"
VT_WAIT_SECONDS = 15
LEGACY_FILES = ["ips.txt", "domains.txt", "urls.txt", "hashes.txt"]

HASH_RE = re.compile(r"[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}")
DOMAIN_RE = re.compile(r"(?=.{4,253}$)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}")
URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://\S+")

flagged = []


def refang(ioc):
    """Turn a defanged IOC back into a real one: hxxp://evil[.]com -> http://evil.com"""
    ioc = ioc.strip()
    ioc = re.sub(r"^hxxp", "http", ioc, flags=re.IGNORECASE)
    for fake, real in [("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("[:]", ":"), ("[://]", "://")]:
        ioc = ioc.replace(fake, real)
    return ioc


def is_private_ip(ip):
    """True for IPs that are not on the public internet (10.x, 192.168.x, 127.x, etc)."""
    try:
        return not ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def detect_type(ioc):
    """Return 'ip', 'url', 'hash' or 'domain', or None if it is none of them."""
    try:
        ipaddress.ip_address(ioc)
        return "ip"
    except ValueError:
        pass
    if URL_RE.fullmatch(ioc):
        return "url"
    if HASH_RE.fullmatch(ioc):
        return "hash"
    if DOMAIN_RE.fullmatch(ioc):
        return "domain"
    return None


def vt_get(url, item):
    """Call VirusTotal and return the JSON, or None if something went wrong."""
    try:
        response = requests.get(url, headers={"x-apikey": vt_key}, timeout=20)
    except requests.RequestException as e:
        print(f"[ERROR] {item} | network problem: {e}")
        return None
    if response.status_code == 401:
        print("[ERROR] VirusTotal key rejected. Check .env")
        return None
    if response.status_code == 429:
        print(f"[ERROR] {item} | rate limit hit, slow down")
        return None
    if response.status_code == 404:
        print(f"[UNKNOWN] {item} | not in VirusTotal")
        return None
    if response.status_code != 200:
        print(f"[ERROR] {item} | request failed: {response.status_code}")
        return None
    return response.json()


def print_vt_result(item, data):
    stats = data["data"]["attributes"]["last_analysis_stats"]
    malicious = stats["malicious"]
    suspicious = stats["suspicious"]
    label = "SUSPICIOUS" if malicious > 0 else "CLEAN"
    if label == "SUSPICIOUS":
        flagged.append(f"{item} (VirusTotal: {malicious} engines)")
    print(f"[{label}] {item} | malicious: {malicious} | suspicious: {suspicious}")


def check_vt(item, url):
    data = vt_get(url, item)
    if data:
        print_vt_result(item, data)


def check_domain(domain):
    check_vt(domain, f"{VT_BASE}/domains/{domain}")


def check_hash(file_hash):
    check_vt(file_hash, f"{VT_BASE}/files/{file_hash}")


def check_url(url):
    # VirusTotal wants the URL as base64 without the "=" padding
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    check_vt(url, f"{VT_BASE}/urls/{url_id}")


def check_ip(ip):
    """Check one IP on AbuseIPDB. Returns False if the run should stop (bad key or rate limit)."""
    headers = {"Accept": "application/json", "Key": api_key}
    querystring = {"ipAddress": ip, "maxAgeInDays": "90"}
    try:
        response = requests.get(ABUSEIPDB_URL, headers=headers, params=querystring, timeout=20)
    except requests.RequestException as e:
        print(f"[ERROR] {ip} | network problem: {e}")
        return True
    if response.status_code == 401:
        print("[ERROR] AbuseIPDB key rejected. Check .env")
        return False
    if response.status_code == 429:
        print(f"[ERROR] {ip} | rate limit hit, slow down")
        return False
    if response.status_code != 200:
        print(ip, "-> request failed:", response.status_code)
        return True

    data = response.json()["data"]
    score = data["abuseConfidenceScore"]
    if score >= 25:
        flagged.append(f"{ip} (AbuseIPDB score: {score})")
        print("SUSPICIOUS", ip, "| score:", score, "| country:", data["countryCode"], "| reports:", data["totalReports"])
    else:
        print(ip, "| score:", score, "| country:", data["countryCode"], "| reports:", data["totalReports"])
    return True


def read_lines(path):
    """Return the non-empty, non-comment lines of a text file, refanged."""
    with open(path) as f:
        return [refang(line) for line in f if line.strip() and not line.strip().startswith("#")]


def collect_iocs(args):
    """Indicators from --ioc and --file, or from the old txt files if neither is given."""
    if args.ioc or args.file:
        iocs = list(args.ioc or [])
        if args.file:
            iocs += read_lines(args.file)
        return iocs
    iocs = []
    for path in LEGACY_FILES:
        if os.path.exists(path):
            iocs += read_lines(path)
    return iocs


def enrich(raw_iocs):
    """Work out what each indicator is and send it to the right lookup."""
    seen = set()
    abuseipdb_ok = True
    vt_calls = 0
    for raw in raw_iocs:
        ioc = refang(raw)
        if not ioc or ioc in seen:
            continue
        seen.add(ioc)
        ioc_type = detect_type(ioc)

        if ioc_type == "ip":
            if is_private_ip(ioc):
                print(f"[SKIPPED] {ioc} | private or reserved IP, not looked up")
            elif abuseipdb_ok:
                abuseipdb_ok = check_ip(ioc)
        elif ioc_type in ("domain", "url", "hash"):
            if vt_calls:
                time.sleep(VT_WAIT_SECONDS)
            vt_calls += 1
            {"domain": check_domain, "url": check_url, "hash": check_hash}[ioc_type](ioc)
        else:
            print(f"[UNKNOWN TYPE] {raw.strip()} | not an IP, domain, URL or hash")


def print_verdict():
    print("\n===== VERDICT =====")
    if flagged:
        print(f"{len(flagged)} item(s) need investigation:")
        for f_item in flagged:
            print(" -", f_item)
    else:
        print("Nothing flagged. All items clean.")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Enrich alert indicators (IPs, domains, URLs, hashes) with AbuseIPDB and VirusTotal."
    )
    parser.add_argument("--ioc", action="append", help="one indicator to check (repeat for more)")
    parser.add_argument("--file", help="text file with mixed indicators, one per line")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if api_key:
        print("Key loaded")
    else:
        print("Key not found")

    enrich(collect_iocs(args))
    print_verdict()


if __name__ == "__main__":
    main()