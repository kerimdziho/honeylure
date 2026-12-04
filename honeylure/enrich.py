"""Source-IP enrichment: ASN, organisation/ISP, country, city.

Two providers, both optional:

  maxmind  - OFFLINE lookups against GeoLite2-City.mmdb + GeoLite2-ASN.mmdb
             (free MaxMind account). Needs `pip install maxminddb`.
             Preferred: no attacker IPs leave your machine, no rate limits.
  ipapi    - ONLINE lookups via ip-api.com's batch endpoint (no key; free tier is
             non-commercial, HTTP only, 15 batches/min). Zero setup, good for demos.

Enrichment runs in the *analyzer*, never in the sensor, so the internet-facing
process needs no outbound network access at all.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import time
import urllib.request

log = logging.getLogger("honeylure.enrich")


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


class MaxMindProvider:
    name = "maxmind"

    def __init__(self, city_db: str, asn_db: str):
        try:
            import maxminddb  # type: ignore
        except ImportError as exc:  # pragma: no cover - depends on optional dep
            raise SystemExit("maxmind provider needs: pip install maxminddb") from exc
        self.city = maxminddb.open_database(city_db) if city_db else None
        self.asn = maxminddb.open_database(asn_db) if asn_db else None

    def lookup(self, ips: list[str]) -> dict[str, dict]:
        out = {}
        for ip in ips:
            c = (self.city.get(ip) if self.city else None) or {}
            a = (self.asn.get(ip) if self.asn else None) or {}
            loc = c.get("location", {})
            out[ip] = {
                "country": c.get("country", {}).get("names", {}).get("en"),
                "country_code": c.get("country", {}).get("iso_code"),
                "city": c.get("city", {}).get("names", {}).get("en"),
                "lat": loc.get("latitude"), "lon": loc.get("longitude"),
                "asn": a.get("autonomous_system_number"),
                "as_org": a.get("autonomous_system_organization"),
                "isp": a.get("autonomous_system_organization"),
            }
        return out


class IpApiProvider:
    name = "ipapi"
    URL = ("http://ip-api.com/batch?fields=status,message,query,country,countryCode,"
           "city,lat,lon,isp,org,as")
    BATCH = 100
    PAUSE = 4.2   # 15 requests/minute on the free tier

    def lookup(self, ips: list[str]) -> dict[str, dict]:
        out: dict[str, dict] = {}
        for i in range(0, len(ips), self.BATCH):
            chunk = ips[i:i + self.BATCH]
            req = urllib.request.Request(self.URL, data=json.dumps(chunk).encode(),
                                         headers={"Content-Type": "application/json",
                                                  "User-Agent": "honeylure-analyzer"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                results = json.load(resp)
            for r in results:
                if r.get("status") != "success":
                    continue
                as_field = r.get("as") or ""          # e.g. "AS14061 DigitalOcean, LLC"
                asn = None
                if as_field.startswith("AS"):
                    num = as_field[2:].split(" ", 1)[0]
                    asn = int(num) if num.isdigit() else None
                out[r["query"]] = {
                    "country": r.get("country"), "country_code": r.get("countryCode"),
                    "city": r.get("city"), "lat": r.get("lat"), "lon": r.get("lon"),
                    "asn": asn, "as_org": r.get("org") or as_field.partition(" ")[2] or None,
                    "isp": r.get("isp"),
                }
            if i + self.BATCH < len(ips):
                time.sleep(self.PAUSE)
        return out


def enrich(conn, provider, limit: int = 5000) -> tuple[int, int]:
    """Look up every source IP not yet in ip_info. Returns (enriched, skipped_private)."""
    rows = conn.execute(
        "SELECT DISTINCT src_ip FROM events WHERE src_ip IS NOT NULL "
        "AND src_ip NOT IN (SELECT ip FROM ip_info) LIMIT ?", (limit,)).fetchall()
    ips = [r["src_ip"] for r in rows]
    public = [ip for ip in ips if is_public(ip)]
    private = [ip for ip in ips if not is_public(ip)]
    conn.executemany("INSERT OR REPLACE INTO ip_info(ip, country, source) VALUES (?, 'Private/Reserved', 'local')",
                     [(ip,) for ip in private])
    results = provider.lookup(public) if public else {}
    conn.executemany(
        "INSERT OR REPLACE INTO ip_info(ip,country,country_code,city,lat,lon,asn,as_org,isp,source) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        [(ip, d["country"], d["country_code"], d["city"], d["lat"], d["lon"], d["asn"],
          d["as_org"], d["isp"], provider.name) for ip, d in results.items()])
    conn.commit()
    return len(results), len(private)
