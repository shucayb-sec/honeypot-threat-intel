#!/usr/bin/env python3
"""Pull the honeypot's public feeds and write them to feeds/.

Standard library only, so the GitHub Actions job needs no installs.

Safety rules, in order:
  1. Every value is validated (IPv4 / SHA-256 / http(s) URL). Bad lines are dropped.
  2. Private/reserved IPs and anything in FEED_EXCLUDE_IPS never get written,
     even if the API somehow served them (defence in depth).
  3. A feed that shrinks suspiciously (API down, empty cache after a restart)
     fails the run instead of overwriting a good feed. Yesterday's data stays.
  4. Nothing is written unless at least one feed's indicators changed, so the
     repo only gets a commit when there's new intel.

Env:
  FEED_BASE_URL     default https://api.shucayb.com
  FEED_EXCLUDE_IPS  optional comma-separated IPs/CIDRs (set as a repo secret)
  FEED_OUT_DIR      default feeds   (relative to the repo root)
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
BASE = os.environ.get("FEED_BASE_URL", "https://api.shucayb.com").rstrip("/")
OUT = ROOT / os.environ.get("FEED_OUT_DIR", "feeds")
README = ROOT / "README.md"
UA = "honeypot-threat-intel-updater/1.0 (+github actions)"
TIMEOUT = 60

# Shrink guard: if the old feed had at least MIN_PREV entries, the new one must
# keep at least MIN_RATIO of them by count. Tune if the feeds are naturally spiky.
MIN_PREV = 20
MIN_RATIO = 0.3
# The IP feed should never be empty on a live honeypot.
REQUIRE_NONEMPTY = {"ips", "ips_all"}
# The API answers 503 for a few minutes after a restart while caches warm.
RETRIES = 4
RETRY_SEC = int(os.environ.get("FEED_RETRY_SEC", "60"))

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
STATS_START, STATS_END = "<!-- STATS:START -->", "<!-- STATS:END -->"


class FeedError(Exception):
    pass


def fetch(path: str) -> str:
    req = urllib.request.Request(BASE + path, headers={"User-Agent": UA})
    for attempt in range(1, RETRIES + 1):
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                return r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code not in (502, 503, 504) or attempt == RETRIES:
                raise FeedError(f"{path}: HTTP {e.code}") from None
        except (urllib.error.URLError, TimeoutError) as e:
            if attempt == RETRIES:
                raise FeedError(f"{path}: {e}") from None
        print(f"{path}: not ready (attempt {attempt}/{RETRIES}), retrying in {RETRY_SEC}s", file=sys.stderr)
        time.sleep(RETRY_SEC)
    raise FeedError(f"{path}: gave up")


def data_lines(text: str) -> list[str]:
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]


def parse_nets(raw: str) -> list:
    nets = []
    for item in raw.split(","):
        item = item.strip()
        if item:
            try:
                nets.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                print(f"warning: ignoring bad FEED_EXCLUDE_IPS entry", file=sys.stderr)
    return nets


EXCLUDE = parse_nets(os.environ.get("FEED_EXCLUDE_IPS", ""))


def ip_ok(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if ip.version != 4 or not ip.is_global or ip.is_multicast:
        return False
    return not any(ip in n for n in EXCLUDE if n.version == 4)


def url_ok(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if parts.scheme not in ("http", "https", "ftp", "tftp") or not parts.hostname:
        return False
    host = parts.hostname
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return "." in host
    return ip_ok(host)


def defang(url: str) -> str:
    """http://evil.example/x -> hxxp://evil[.]example/x (host dots only)."""
    parts = urlsplit(url)
    scheme = parts.scheme.replace("http", "hxxp").replace("ftp", "fxp")
    netloc = parts.netloc.replace(".", "[.]")
    rest = url.split(parts.netloc, 1)[1] if parts.netloc else ""
    return f"{scheme}://{netloc}{rest}"


def previous_count(name: str) -> int:
    p = OUT / name
    return len(data_lines(p.read_text())) if p.exists() else 0


def guard(key: str, filename: str, new: list[str]) -> None:
    prev = previous_count(filename)
    if key in REQUIRE_NONEMPTY and not new:
        raise FeedError(f"{key}: API returned 0 indicators, refusing to overwrite ({prev} kept)")
    if prev >= MIN_PREV and len(new) < prev * MIN_RATIO:
        raise FeedError(f"{key}: dropped from {prev} to {len(new)} (< {MIN_RATIO:.0%}), refusing to overwrite")


def header(title: str, count: int, extra: list[str]) -> str:
    lines = [f"# {title}", f"# source: {BASE}  (honeypot network, see README)",
             *[f"# {e}" for e in extra], f"# count: {count}"]
    return "\n".join(lines) + "\n"


def main() -> int:
    meta = json.loads(fetch("/feeds/metadata"))
    feeds_meta = meta.get("feeds", {})

    ip_key = lambda s: tuple(int(o) for o in s.split("."))
    ips = sorted({v for v in data_lines(fetch("/feeds/ips.txt")) if ip_ok(v)}, key=ip_key)
    ips_all = sorted({v for v in data_lines(fetch("/feeds/ips_all.txt")) if ip_ok(v)}, key=ip_key)
    hashes = sorted({v.lower() for v in data_lines(fetch("/feeds/hashes.txt")) if SHA256_RE.match(v.lower())})
    urls = sorted({v for v in data_lines(fetch("/feeds/urls.txt")) if url_ok(v)})

    stix = json.loads(fetch("/feeds/stix"))
    if stix.get("type") != "bundle" or not isinstance(stix.get("objects"), list):
        raise FeedError("stix: not a STIX bundle")
    kept = []
    for o in stix["objects"]:
        m = re.search(r"ipv4-addr:value = '([^']+)'", o.get("pattern", ""))
        if m and not ip_ok(m.group(1)):
            continue
        kept.append(o)
    stix["objects"] = kept

    guard("ips", "ips.txt", ips)
    guard("ips_all", "ips_all.txt", ips_all)
    guard("hashes", "hashes.txt", hashes)
    guard("urls", "urls_defanged.txt", urls)

    min_risk = feeds_meta.get("ips", {}).get("min_risk_score", "?")
    min_vt = feeds_meta.get("hashes", {}).get("min_vt_malicious", "?")
    all_days = feeds_meta.get("ips_all", {}).get("window_days", "?")
    outputs = {
        "ips.txt": header("Honeypot attacker IPv4 addresses", len(ips),
                          [f"threshold: risk_score >= {min_risk} over 7 days"]) + "".join(i + "\n" for i in ips),
        "ips_all.txt": header("ALL attacker IPv4 addresses seen by the honeypot (no risk threshold)", len(ips_all),
                              [f"window: last {all_days} days, any connection to a honeypot port",
                               "includes research scanners; prefer rate-limit/alert over hard block"])
                       + "".join(i + "\n" for i in ips_all),
        "hashes.txt": header("SHA-256 of malware payloads captured by the honeypot", len(hashes),
                             [f"threshold: VirusTotal malicious >= {min_vt}"]) + "".join(h + "\n" for h in hashes),
        "urls_defanged.txt": header("Malware download URLs from attacker commands (DEFANGED)", len(urls),
                                    ["WARNING: live malware. Re-fang only inside a sandbox.",
                                     "re-fang: hxxp->http, fxp->ftp, [.]->."]) + "".join(defang(u) + "\n" for u in urls),
    }

    changed = [n for n, body in outputs.items()
               if not (OUT / n).exists() or (OUT / n).read_text() != body]
    if not changed:
        print("no indicator changes; nothing written")
        return 0

    OUT.mkdir(parents=True, exist_ok=True)
    for n, body in outputs.items():
        (OUT / n).write_text(body)
    # STIX carries a timestamp in every object, so it's only rewritten with real changes.
    (OUT / "stix.json").write_text(json.dumps(stix, indent=1, sort_keys=True) + "\n")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    (OUT / "metadata.json").write_text(json.dumps({
        "updated": now, "source": BASE,
        "counts": {"ips": len(ips), "ips_all": len(ips_all), "hashes": len(hashes), "urls": len(urls),
                   "stix_objects": len(kept)},
        "thresholds": {"min_risk_score": min_risk, "min_vt_malicious": min_vt,
                       "ips_all_window_days": all_days},
    }, indent=2) + "\n")

    if README.exists():
        text = README.read_text()
        if STATS_START in text and STATS_END in text:
            stats = (f"{STATS_START}\n| Feed | Indicators |\n|---|---|\n"
                     f"| High-risk IPs | {len(ips):,} |\n| All attacker IPs | {len(ips_all):,} |\n| Hashes | {len(hashes):,} |\n| URLs | {len(urls):,} |\n\n"
                     f"_Last updated {now}_\n{STATS_END}")
            pre, rest = text.split(STATS_START, 1)
            post = rest.split(STATS_END, 1)[1]
            README.write_text(pre + stats + post)

    print(f"updated {', '.join(changed)}: ips={len(ips)} ips_all={len(ips_all)} hashes={len(hashes)} urls={len(urls)}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (FeedError, OSError, ValueError) as e:   # URLError/HTTPError are OSErrors
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
