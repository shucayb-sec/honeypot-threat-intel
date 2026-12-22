# Honeypot Threat Intel

Free, daily-updated indicators from a live honeypot network: attacker IPs,
malware payload hashes and malware download URLs, plus a STIX 2.1 bundle.

Collected by [honeypot-soc](https://github.com/shucayb-sec/honeypot-soc)
(Cowrie SSH + a custom multi-port sensor on a UK VPS) and refreshed every day
by GitHub Actions from the public API at `https://api.shucayb.com/feeds/`.

<!-- STATS:START -->
| Feed | Indicators |
|---|---|
| High-risk IPs | 5 |
| All attacker IPs | 339 |
| Hashes | 36 |
| URLs | 63 |

_Last updated 2026-12-22T14:08:38Z_
<!-- STATS:END -->

## Feeds

| File | Format | What |
|---|---|---|
| [`feeds/ips.txt`](feeds/ips.txt) | one IPv4 per line | Sources with risk score ≥ 45 over the last 7 days (brute force, command execution, payload drops) |
| [`feeds/ips_all.txt`](feeds/ips_all.txt) | one IPv4 per line | **Every** source IP that touched a honeypot port in the last 7 days, no risk threshold. Bigger and noisier |
| [`feeds/hashes.txt`](feeds/hashes.txt) | one SHA-256 per line | Payloads captured by the honeypot and flagged by at least one VirusTotal engine |
| [`feeds/urls_defanged.txt`](feeds/urls_defanged.txt) | one URL per line, **defanged** | Malware download URLs seen in attacker commands |
| [`feeds/stix.json`](feeds/stix.json) | STIX 2.1 bundle | IP and hash indicators for MISP, OpenCTI, Sentinel |
| [`feeds/metadata.json`](feeds/metadata.json) | JSON | Counts, thresholds, last update |

Lines starting with `#` are comments. Raw links for blocklists:

```
https://raw.githubusercontent.com/shucayb-sec/honeypot-threat-intel/main/feeds/ips.txt
https://raw.githubusercontent.com/shucayb-sec/honeypot-threat-intel/main/feeds/ips_all.txt
https://raw.githubusercontent.com/shucayb-sec/honeypot-threat-intel/main/feeds/hashes.txt
```

URLs are defanged (`hxxp://evil[.]example/x`) so nothing renders them as
clickable links. To re-fang: `sed -e 's/hxxp/http/; s/fxp/ftp/; s/\[\.\]/./g'`.
They point at live malware: only fetch them inside a sandbox.

## Use with care

- **False positives happen.** The IP list will include research and
  internet-measurement scanners (Shodan, Censys and similar) and compromised
  hosts that are also used legitimately. Prefer alerting or rate-limiting
  over hard blocking, and allow-list your own infrastructure.
- `ips.txt` is the short, high-confidence list. `ips_all.txt` is everything
  that connected, so it suits alerting, enrichment or rate-limiting better
  than hard blocking.
- IPs churn quickly. Pull daily; don't keep old copies as a permanent blocklist.
- One honeypot sees a small slice of the internet. Combine with other sources.
- No warranty. See the licence.

## How it's updated

[`update-feeds.yml`](.github/workflows/update-feeds.yml) runs daily at 06:17
UTC and on demand. [`scripts/update_feeds.py`](scripts/update_feeds.py)
(standard library only):

1. Pulls the feeds from the public API. The honeypot server holds no GitHub
   credentials; GitHub pulls, the server never pushes.
2. Validates every line and drops private or excluded IPs.
3. Refuses to overwrite a good feed with an empty or sharply shrunk one
   (for example while the API restarts). The run fails and yesterday's data stays.
4. Commits only when indicators actually change.

## Licence

Data in `feeds/`: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
Attribute as "Shucayb honeypot-threat-intel". Code in `scripts/` and
`.github/`: MIT (see [LICENSE](LICENSE)).
