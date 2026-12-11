import time
import os
import requests
from dotenv import load_dotenv

load_dotenv()
api_key = os.getenv("ABUSEIPDB_KEY")
vt_key = os.getenv("VT_API_KEY")

if api_key:
    print("Key loaded")
else:
    print("Key not found")

with open("ips.txt") as f:
    ips = [line.strip() for line in f if line.strip()]

url = "https://api.abuseipdb.com/api/v2/check"

headers = {
    "Accept": "application/json",
    "Key": api_key
}

for ip in ips:
    querystring = {
        "ipAddress": ip,
        "maxAgeInDays": "90"
    }
        try:
        response = requests.get(url, headers=headers, timeout=20)
    except requests.RequestException as e:
        print(f"[ERROR] {file_hash} | network problem: {e}")
        return
    if response.status_code == 401:
        print("[ERROR] VirusTotal key rejected. Check .env")
        return
    if response.status_code == 429:
        print(f"[ERROR] {file_hash} | rate limit hit, slow down")
        return
    if response.status_code != 200:
        print(ip, "-> request failed:", response.status_code)
        continue

    data = response.json()["data"]
    score = data["abuseConfidenceScore"]

    if score >= 25:
        print("SUSPICIOUS", ip, "| score:", score, "| country:", data["countryCode"], "| reports:", data["totalReports"])
    else:
        print(ip, "| score:", score, "| country:", data["countryCode"], "| reports:", data["totalReports"])

def check_domain(domain, vt_key):
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": vt_key}
    response = requests.get(url, headers=headers, timeout=10)

    if response.status_code == 404:
        print(f"{domain}: no VirusTotal data")
        return

    stats = response.json()["data"]["attributes"]["last_analysis_stats"]
    malicious = stats["malicious"]
    suspicious = stats["suspicious"]

    label = "SUSPICIOUS" if malicious > 0 else "CLEAN"
    print(f"[{label}] {domain} | malicious: {malicious} | suspicious: {suspicious}")

def check_hash(file_hash, vt_key):
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": vt_key}
    response = requests.get(url, headers=headers)
    if response.status_code == 404:
        print(f"[UNKNOWN] {file_hash} | not in VirusTotal")
        return
    stats = response.json()["data"]["attributes"]["last_analysis_stats"]
    malicious = stats["malicious"]
    suspicious = stats["suspicious"]
    label = "SUSPICIOUS" if malicious > 0 else "CLEAN"
    print(f"[{label}] {file_hash} | malicious: {malicious} | suspicious: {suspicious}")

with open("domains.txt") as f:
    for line in f:
        domain = line.strip()
        if domain:
            check_domain(domain, vt_key)
            time.sleep(15)

with open("hashes.txt") as f:
    for line in f:
        file_hash = line.strip()
        if file_hash:
            check_hash(file_hash, vt_key)
            time.sleep(15)