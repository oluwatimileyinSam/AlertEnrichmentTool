# Alert Enrichment Tool

[![tests](https://github.com/oluwatimileyinSam/AlertEnrichmentTool/actions/workflows/tests.yml/badge.svg)](https://github.com/oluwatimileyinSam/AlertEnrichmentTool/actions/workflows/tests.yml)

A Python tool that enriches security alert indicators (IPs, domains, file hashes) with threat intelligence, then gives a final verdict on what needs investigation. Built to speed up Tier 1 SOC triage.

## What it does

| Indicator | Source | Flagged when |
|---|---|---|
| IP address | AbuseIPDB | Abuse confidence score is 25 or higher |
| Domain | VirusTotal | 1 or more engines detect it as malicious |
| File hash (MD5/SHA1/SHA256) | VirusTotal | 1 or more engines detect it as malicious |

It handles network errors, rejected API keys, rate limits and unknown indicators without crashing.

## Sample output

```
SUSPICIOUS 181.215.65.37 | score: 66 | country: US | reports: 54
[CLEAN] google.com | malicious: 0 | suspicious: 0
[SUSPICIOUS] malware.wicar.org | malicious: 13 | suspicious: 1
[SUSPICIOUS] 44d88612fea8a8f36de82e1278abb02f | malicious: 64 | suspicious: 0

===== VERDICT =====
3 item(s) need investigation:
 - 181.215.65.37 (AbuseIPDB score: 66)
 - malware.wicar.org (VirusTotal: 13 engines)
 - 44d88612fea8a8f36de82e1278abb02f (VirusTotal: 64 engines)
```

## Setup

1. Clone the repo and install dependencies:
   ```
   git clone https://github.com/oluwatimileyinSam/AlertEnrichmentTool.git
   cd AlertEnrichmentTool
   pip install -r requirements.txt
   ```
2. Get free API keys from [AbuseIPDB](https://www.abuseipdb.com) and [VirusTotal](https://www.virustotal.com).
3. Copy `.env.example` to `.env` and add your keys.

## Usage

Put one indicator per line in `ips.txt`, `domains.txt` and `hashes.txt`, then run:
```
python3 checker.py
```
VirusTotal lookups wait 15 seconds between requests to stay within the free API limit.

## Running tests

The tests mock every AbuseIPDB and VirusTotal call, so no API keys or internet are needed:
```
python3 -m unittest discover -s tests -v
```
They also run automatically on every push with GitHub Actions.

## Skills shown

Threat intelligence enrichment, REST API integration, IOC triage, error handling, secure key management with environment variables.

## Author

Oluwatimileyin Fagoyinbo | [LinkedIn](https://linkedin.com/in/oluwatimileyin-fagoyinbo-b08885247)