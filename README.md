# Alert Enrichment Tool

[![tests](https://github.com/oluwatimileyinSam/AlertEnrichmentTool/actions/workflows/tests.yml/badge.svg)](https://github.com/oluwatimileyinSam/AlertEnrichmentTool/actions/workflows/tests.yml)

A Python tool that enriches security alert indicators (IPs, domains, URLs, file hashes) with threat intelligence, then gives a final verdict on what needs investigation. Built to speed up Tier 1 SOC triage: paste the IOCs from an alert, get one answer.

## What it does

| Indicator | Source | Flagged when |
|---|---|---|
| IP address (IPv4/IPv6) | AbuseIPDB | Abuse confidence score is 25 or higher |
| Domain | VirusTotal | 1 or more engines detect it as malicious |
| URL | VirusTotal | 1 or more engines detect it as malicious |
| File hash (MD5/SHA1/SHA256) | VirusTotal | 1 or more engines detect it as malicious |

It also:

- **Detects the IOC type by itself**, so one mixed list from an alert ticket just works
- **Refangs defanged IOCs** like `hxxp://evil[.]com` and `1.2.3[.]4`, the way analysts share them
- **Skips private and reserved IPs** (10.x, 172.16-31.x, 192.168.x, 127.x) so no API calls are wasted on internal hosts
- **Removes duplicates** and ignores `#` comment lines
- **Saves a JSON report** for the ticket or a SIEM/SOAR with `--json`
- Handles network errors, rejected API keys, rate limits and unknown indicators without crashing

## Sample output

Real run on 21 Dec 2026 against the sample alert file:

```
$ python3 checker.py --file samples/alert_4471.txt --json
Key loaded
SUSPICIOUS 181.215.65.37 | score: 71 | country: US | reports: 58
[SKIPPED] 10.0.0.5 | private or reserved IP, not looked up
[SUSPICIOUS] malware.wicar.org | malicious: 12 | suspicious: 1
[SUSPICIOUS] http://malware.wicar.org/data/eicar.com | malicious: 16 | suspicious: 1
[SUSPICIOUS] 44d88612fea8a8f36de82e1278abb02f | malicious: 64 | suspicious: 0

===== VERDICT =====
4 item(s) need investigation:
 - 181.215.65.37 (AbuseIPDB score: 71)
 - malware.wicar.org (VirusTotal: 12 engines)
 - http://malware.wicar.org/data/eicar.com (VirusTotal: 16 engines)
 - 44d88612fea8a8f36de82e1278abb02f (VirusTotal: 64 engines)

JSON report saved: reports/enrichment_20261221_060841.json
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

Check one or more indicators straight from the command line:
```
python3 checker.py --ioc 185.220.101[.]4 --ioc evil-login[.]top
```

Check a mixed list copied from an alert (one indicator per line, any type, defanged is fine):
```
python3 checker.py --file samples/alert_4471.txt
```

Add `--json` to any run to save the results in `reports/`:
```
python3 checker.py --file samples/alert_4471.txt --json
```

With no options it reads `ips.txt`, `domains.txt`, `urls.txt` and `hashes.txt` like before.

VirusTotal lookups wait 15 seconds between requests to stay within the free API limit (4 per minute).

## JSON report

```json
{
  "generated": "2026-12-21T06:08:41",
  "total": 5,
  "flagged": 4,
  "not_checked": 0,
  "results": [
    {
      "indicator": "181.215.65.37",
      "type": "ip",
      "source": "AbuseIPDB",
      "verdict": "SUSPICIOUS",
      "details": "score: 71, country: US, reports: 58"
    }
  ]
}
```

Verdicts: `SUSPICIOUS`, `CLEAN`, `SKIPPED` (private IP), `NO DATA` (not in VirusTotal or the lookup failed), `UNKNOWN TYPE`.

If any lookup fails (bad key, rate limit, network error), the verdict says so and lists those items. It never reports a failed lookup as clean.

## Running tests

The tests mock every AbuseIPDB and VirusTotal call, so no API keys or internet are needed:
```
python3 -m unittest discover -s tests -v
```
They also run automatically on every push with GitHub Actions.

## Skills shown

Threat intelligence enrichment, IOC triage, IOC refanging and type detection, REST API integration, JSON reporting, error handling, unit testing with mocks, CI with GitHub Actions, secure key management with environment variables.

## License

MIT

## Author

Oluwatimileyin Fagoyinbo | [LinkedIn](https://linkedin.com/in/oluwatimileyin-fagoyinbo-b08885247)
