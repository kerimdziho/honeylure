"""Command-line entry point.

  honeylure serve                 run the sensor (config via HONEYLURE_* env vars)
  honeylure top                   quick terminal summary straight from the JSONL logs
  honeylure ingest                load new JSONL events into SQLite
  honeylure enrich --provider X   add ASN / geo / ISP to source IPs
  honeylure report                write a static HTML report
  honeylure analyze               ingest + enrich + report in one go (used by cron/systemd timer)
"""

from __future__ import annotations

import argparse
import collections
import glob
import json
import logging
import os
import sys
from datetime import datetime, timedelta, timezone

from . import __version__
from .config import Config


def _since(value: str | None) -> str | None:
    """'24h', '7d' or an ISO timestamp -> ISO timestamp string."""
    if not value:
        return None
    unit = value[-1].lower()
    if unit in "hd" and value[:-1].isdigit():
        delta = timedelta(hours=int(value[:-1])) if unit == "h" else timedelta(days=int(value[:-1]))
        return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%S")
    return value


def cmd_serve(args, cfg: Config):
    from .server import serve
    serve(cfg, echo=args.echo)


def cmd_top(args, cfg: Config):
    since = _since(args.since)
    counters = {k: collections.Counter() for k in
                ("ip", "path", "user_agent", "tag", "trap", "credentials", "method")}
    total = 0
    for path in sorted(glob.glob(os.path.join(cfg.log_dir, "events.jsonl*"))):
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if since and r.get("ts", "") < since:
                    continue
                total += 1
                counters["ip"][r.get("src_ip")] += 1
                counters["method"][r.get("method")] += 1
                counters["path"][r.get("path")] += 1
                counters["user_agent"][r.get("user_agent") or "(none)"] += 1
                counters["trap"][r.get("trap")] += 1
                for t in r.get("tags", []):
                    counters["tag"][t] += 1
                if r.get("credentials"):
                    c = r["credentials"]
                    counters["credentials"][f'{c.get("username")!s} : {c.get("password")!s}'] += 1
    print(f"{total:,} events in {cfg.log_dir}" + (f" since {since}" if since else ""))
    for name, counter in counters.items():
        counter.pop(None, None)
        if not counter:
            continue
        label = {"ip": "source IPs", "credentials": "credential pairs", "user_agent": "User-Agents",
                 "tag": "tags", "trap": "traps", "path": "paths", "method": "methods"}[name]
        print(f"\nTop {label}")
        for key, n in counter.most_common(args.n):
            print(f"  {n:7,}  {str(key)[:110]}")


def _provider(args):
    from .enrich import IpApiProvider, MaxMindProvider
    if args.provider == "maxmind":
        return MaxMindProvider(args.city_db, args.asn_db)
    return IpApiProvider()


def cmd_ingest(args, cfg):
    from .store import connect, ingest
    n = ingest(connect(args.db), cfg.log_dir)
    print(f"ingested {n:,} new events into {args.db}")


def cmd_enrich(args, cfg):
    from .enrich import enrich
    from .store import connect
    if args.provider == "none":
        print("enrichment disabled")
        return
    done, private = enrich(connect(args.db), _provider(args))
    print(f"enriched {done:,} IPs via {args.provider} ({private:,} private/reserved skipped)")


def cmd_report(args, cfg):
    from .report import gather, render
    from .store import connect
    html = render(gather(connect(args.db), since=_since(args.since), top=args.n))
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    tmp = args.out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(html)
    os.replace(tmp, args.out)
    print(f"report written to {args.out}")


def cmd_analyze(args, cfg):
    cmd_ingest(args, cfg)
    try:
        cmd_enrich(args, cfg)
    except Exception as exc:  # enrichment is best-effort; the report still gets built
        print(f"enrichment skipped: {exc}", file=sys.stderr)
    cmd_report(args, cfg)


def main(argv=None):
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(message)s")
    cfg = Config.from_env()
    data_dir = os.environ.get("HONEYLURE_DATA_DIR", os.path.dirname(os.path.abspath(cfg.log_dir)))

    p = argparse.ArgumentParser(prog="honeylure", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"honeylure {__version__}")
    p.add_argument("--log-dir", help="override HONEYLURE_LOG_DIR")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the honeypot sensor")
    s.add_argument("--echo", action="store_true", help="also print events to stdout")
    s.set_defaults(func=cmd_serve)

    t = sub.add_parser("top", help="terminal summary from raw logs")
    t.add_argument("-n", type=int, default=10)
    t.add_argument("--since", help="e.g. 24h, 7d or ISO timestamp")
    t.set_defaults(func=cmd_top)

    def db_opts(sp):
        sp.add_argument("--db", default=os.path.join(data_dir, "honeylure.db"))

    def enrich_opts(sp):
        sp.add_argument("--provider", choices=("ipapi", "maxmind", "none"),
                        default=os.environ.get("HONEYLURE_ENRICH_PROVIDER", "ipapi"))
        sp.add_argument("--city-db", default=os.environ.get("HONEYLURE_GEOIP_CITY_DB", ""))
        sp.add_argument("--asn-db", default=os.environ.get("HONEYLURE_GEOIP_ASN_DB", ""))

    def report_opts(sp):
        sp.add_argument("--out", default=os.path.join(data_dir, "reports", "report.html"))
        sp.add_argument("--since", help="e.g. 24h, 7d or ISO timestamp")
        sp.add_argument("-n", type=int, default=15)

    i = sub.add_parser("ingest", help="load JSONL into SQLite")
    db_opts(i)
    i.set_defaults(func=cmd_ingest)

    e = sub.add_parser("enrich", help="ASN / geo / ISP enrichment")
    db_opts(e)
    enrich_opts(e)
    e.set_defaults(func=cmd_enrich)

    r = sub.add_parser("report", help="build static HTML report")
    db_opts(r)
    report_opts(r)
    r.set_defaults(func=cmd_report)

    a = sub.add_parser("analyze", help="ingest + enrich + report")
    db_opts(a)
    enrich_opts(a)
    report_opts(a)
    a.set_defaults(func=cmd_analyze)

    args = p.parse_args(argv)
    if args.log_dir:
        cfg = Config(**{**cfg.__dict__, "log_dir": args.log_dir})
    args.func(args, cfg)


if __name__ == "__main__":
    main()
