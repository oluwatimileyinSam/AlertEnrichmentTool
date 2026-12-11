import time
import os
import requests
from dotenv import load_dotenv

load_dotenv()
api_key = os.getenv("ABUSEIPDB_KEY")
vt_key = os.getenv("VT_API_KEY")

flagged = []

if api_key:
    print("Key loaded")
else:
    print("Key not found")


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


# IP checks (AbuseIPDB)
with open("ips.txt") as f:
    ips = [line.strip() for line in f if line.strip()]

url = "https://api.abuseipdb.com/api/v2/check"
headers = {"Accept": "application/json", "Key": api_key}

for ip in ips:
    querystring = {"ipAddress": ip, "maxAgeInDays": "90"}
    try:
        response = requests.get(url, headers=headers, params=querystring, timeout=20)
    except requests.RequestException as e:
        print(f"[ERROR] {ip} | network problem: {e}")
        continue
    if response.status_code == 401:
        print("[ERROR] AbuseIPDB key rejected. Check .env")
        break
    if response.status_code == 429:
        print(f"[ERROR] {ip} | rate limit hit, slow down")
        break
    if response.status_code != 200:
        print(ip, "-> request failed:", response.status_code)
        continue

    data = response.json()["data"]
    score = data["abuseConfidenceScore"]
    if score >= 25:
        flagged.append(f"{ip} (AbuseIPDB score: {score})")
        print("SUSPICIOUS", ip, "| score:", score, "| country:", data["countryCode"], "| reports:", data["totalReports"])
    else:
        print(ip, "| score:", score, "| country:", data["countryCode"], "| reports:", data["totalReports"])

# Domain checks (VirusTotal)
with open("domains.txt") as f:
    for line in f:
        domain = line.strip()
        if domain:
            check_domain(domain)
            time.sleep(15)

# Hash checks (VirusTotal)
with open("hashes.txt") as f:
    for line in f:
        file_hash = line.strip()
        if file_hash:
            check_hash(file_hash)
            time.sleep(15)

# Final verdict
print("\n===== VERDICT =====")
if flagged:
    print(f"{len(flagged)} item(s) need investigation:")
    for f_item in flagged:
        print(" -", f_item)
else:
    print("Nothing flagged. All items clean.")