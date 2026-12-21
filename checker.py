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


def check_domain(domain):
    data = vt_get(f"https://www.virustotal.com/api/v3/domains/{domain}", domain)
    if data:
        print_vt_result(domain, data)


def check_hash(file_hash):
    data = vt_get(f"https://www.virustotal.com/api/v3/files/{file_hash}", file_hash)
    if data:
        print_vt_result(file_hash, data)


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


def print_verdict():
    print("\n===== VERDICT =====")
    if flagged:
        print(f"{len(flagged)} item(s) need investigation:")
        for f_item in flagged:
            print(" -", f_item)
    else:
        print("Nothing flagged. All items clean.")


def main():
    if api_key:
        print("Key loaded")
    else:
        print("Key not found")

    # IP checks (AbuseIPDB)
    for ip in read_lines("ips.txt"):
        if is_private_ip(ip):
            print(f"[SKIPPED] {ip} | private or reserved IP, not looked up")
            continue
        if not check_ip(ip):
            break

    # Domain checks (VirusTotal)
    for domain in read_lines("domains.txt"):
        check_domain(domain)
        time.sleep(15)

    # Hash checks (VirusTotal)
    for file_hash in read_lines("hashes.txt"):
        check_hash(file_hash)
        time.sleep(15)

    # Final verdict
    print_verdict()


if __name__ == "__main__":
    main()