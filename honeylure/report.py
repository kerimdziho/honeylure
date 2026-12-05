"""Static, self-contained HTML threat report built from the SQLite store.

Security: every value in this report is attacker-controlled. All of it goes
through html.escape, and the page ships a CSP with `script-src 'none'`, so even
an escaping bug could not execute script. Charts are pure SVG/CSS; hover detail
uses native <title> tooltips.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from html import escape

EXPLOIT_TAGS = ("log4shell", "sqli", "path_traversal", "lfi", "cmd_injection", "ssti",
                "xss", "php_exploit", "iot_exploit")


def _q(conn, sql, *args):
    return [dict(r) for r in conn.execute(sql, args).fetchall()]


def gather(conn, since: str | None = None, top: int = 15) -> dict:
    where, args = ("WHERE e.ts >= ?", [since]) if since else ("", [])
    w = where.replace("e.", "")
    summary = _q(conn, f"""SELECT COUNT(*) events, COUNT(DISTINCT src_ip) ips,
        COUNT(DISTINCT path) paths, MIN(ts) first, MAX(ts) last,
        SUM(username IS NOT NULL OR password IS NOT NULL) logins
        FROM events {w}""", *args)[0]
    summary["countries"] = _q(conn, f"""SELECT COUNT(DISTINCT i.country_code) n FROM events e
        JOIN ip_info i ON i.ip=e.src_ip {where}""", *args)[0]["n"]

    span_days = 0.0
    if summary["first"]:
        t0 = datetime.fromisoformat(summary["first"].replace("Z", "+00:00"))
        t1 = datetime.fromisoformat(summary["last"].replace("Z", "+00:00"))
        span_days = (t1 - t0).total_seconds() / 86400
    bucket_len, bucket_name = (13, "hour") if span_days <= 7 else (10, "day")

    def top_of(col, extra_where=""):
        cond = " AND ".join(c for c in (w.replace("WHERE ", ""), extra_where) if c)
        cond = f"WHERE {cond}" if cond else ""
        return _q(conn, f"SELECT {col} k, COUNT(*) n FROM events {cond} GROUP BY k "
                        f"ORDER BY n DESC LIMIT ?", *args, top)

    data = {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "since": since,
        "summary": summary,
        "bucket": bucket_name,
        "timeline": _q(conn, f"SELECT substr(ts,1,{bucket_len}) k, COUNT(*) n FROM events {w} "
                             f"GROUP BY k ORDER BY k", *args),
        "tags": _q(conn, f"""SELECT t.tag k, COUNT(*) n FROM event_tags t JOIN events e
                   ON e.id=t.event_id {where} GROUP BY k ORDER BY n DESC LIMIT ?""", *args, top),
        "paths": top_of("path", "path IS NOT NULL"),
        "user_agents": top_of("COALESCE(user_agent,'(none)')", "event='http_request'"),
        "traps": top_of("trap", "trap IS NOT NULL"),
        "credentials": top_of("COALESCE(username,'') || '  :  ' || COALESCE(password,'')",
                              "(username IS NOT NULL OR password IS NOT NULL)"),
        "countries": _q(conn, f"""SELECT COALESCE(i.country,'(not enriched)') k, COUNT(*) n
                   FROM events e LEFT JOIN ip_info i ON i.ip=e.src_ip {where}
                   GROUP BY k ORDER BY n DESC LIMIT ?""", *args, top),
        "asns": _q(conn, f"""SELECT COALESCE('AS'||i.asn||'  '||COALESCE(i.as_org,''),
                   '(not enriched)') k, COUNT(*) n FROM events e LEFT JOIN ip_info i
                   ON i.ip=e.src_ip {where} GROUP BY k ORDER BY n DESC LIMIT ?""", *args, top),
        "ips": _q(conn, f"""SELECT e.src_ip ip, COUNT(*) n, COUNT(DISTINCT e.path) paths,
                   MIN(e.ts) first, MAX(e.ts) last, i.country_code cc, i.asn, i.as_org
                   FROM events e LEFT JOIN ip_info i ON i.ip=e.src_ip {where}
                   GROUP BY e.src_ip ORDER BY n DESC LIMIT ?""", *args, top),
    }
    data["simulated"] = conn.execute(
        "SELECT COUNT(*) FROM ip_info WHERE source='simulated'").fetchone()[0] > 0
    marks = ",".join("?" * len(EXPLOIT_TAGS))
    cond = f"{where} {'AND' if where else 'WHERE'} t.tag IN ({marks})"
    data["payloads"] = _q(conn, f"""SELECT e.ts, e.src_ip, e.method, e.target, e.tags,
        substr(e.body,1,300) body
        FROM events e JOIN event_tags t ON t.event_id=e.id {cond}
        GROUP BY e.id ORDER BY e.ts DESC LIMIT 40""", *args, *EXPLOIT_TAGS)
    return data


# ---------------------------------------------------------------- rendering

CSS = """
:root{color-scheme:light;--surface:#ffffff;--page:#f6f7f9;--ink:#191919;--ink-2:#666666;
--rule:#e4e6ea;--series:#257de0;--series-hover:#1b5fae;--chip:#eef2f8;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){color-scheme:dark;--surface:#191919;
--page:#111111;--ink:#efefef;--ink-2:#9c9c9c;--rule:#2c2c2c;--series:#338ced;--series-hover:#6aaaf2;--chip:#22262d}}
:root[data-theme=dark]{color-scheme:dark;--surface:#191919;--page:#111111;--ink:#efefef;--ink-2:#9c9c9c;
--rule:#2c2c2c;--series:#338ced;--series-hover:#6aaaf2;--chip:#22262d}
*{box-sizing:border-box}body{margin:0;background:var(--page);color:var(--ink);
font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1180px;margin:0 auto;padding:28px 16px 60px}
h1{font-size:22px;margin:0}h2{font-size:15px;margin:0 0 12px}.muted{color:var(--ink-2)}
header{display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;align-items:baseline;margin-bottom:20px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:16px}
.tile,.card{background:var(--surface);border:1px solid var(--rule);border-radius:10px;padding:16px}
.tile .v{font-size:26px;font-weight:650;font-variant-numeric:tabular-nums}.tile .l{color:var(--ink-2);font-size:12px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,520px),1fr));gap:16px;margin-top:16px}
table{width:100%;border-collapse:collapse}
td,th{padding:5px 6px;text-align:left;vertical-align:top;border-bottom:1px solid var(--rule)}
th{font-size:12px;color:var(--ink-2);font-weight:600}
td.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap;width:1%}
td.k{font-family:var(--mono);font-size:12.5px;word-break:break-all}
.barcell{width:34%}.bar{height:10px;border-radius:0 4px 4px 0;background:var(--series);min-width:2px}
tr:hover .bar{background:var(--series-hover)}
.tl svg{width:100%;height:auto;display:block}.tl rect.b{fill:var(--series)}.tl rect.b:hover{fill:var(--series-hover)}
.tl text{fill:var(--ink-2);font-size:11px}.tl line{stroke:var(--rule)}
.chip{display:inline-block;background:var(--chip);border-radius:4px;padding:0 6px;
margin:1px 2px 1px 0;font-size:11.5px;font-family:var(--mono)}
.payloads td{font-size:12.5px}.payloads .k{max-width:520px}
footer{margin-top:28px;font-size:12px;color:var(--ink-2)}
"""


SIM_BANNER = ('<p class="card" style="border-style:dashed;margin:0 0 16px"><strong>Simulated data.</strong> '
              'This report contains demo traffic from tools/simulate_traffic.py with made-up geo/ASN values '
              'for RFC 5737 documentation IPs. It is not real threat intelligence.</p>')


def _e(v) -> str:
    return escape("" if v is None else str(v), quote=True)


def _bars(title: str, rows: list[dict], label: str) -> str:
    if not rows:
        return f'<section class="card"><h2>{_e(title)}</h2><p class="muted">No data yet.</p></section>'
    peak = max(r["n"] for r in rows) or 1
    body = "".join(
        f'<tr title="{_e(r["k"])}: {r["n"]:,}"><td class="k">{_e(r["k"])[:300]}</td>'
        f'<td class="n">{r["n"]:,}</td><td class="barcell"><div class="bar" '
        f'style="width:{100 * r["n"] / peak:.1f}%"></div></td></tr>' for r in rows)
    return (f'<section class="card"><h2>{_e(title)}</h2><table><thead><tr><th>{_e(label)}</th>'
            f'<th class="n">Events</th><th></th></tr></thead><tbody>{body}</tbody></table></section>')


def _timeline(rows: list[dict], bucket: str) -> str:
    if not rows:
        return '<section class="card tl"><h2>Activity over time</h2><p class="muted">No data yet.</p></section>'
    W, H, pad_l, pad_b, pad_t = 1000, 220, 44, 26, 10
    peak = max(r["n"] for r in rows)
    n = len(rows)
    slot = (W - pad_l) / n
    bw = max(1.0, slot - 2)              # 2px surface gap between bars
    plot_h = H - pad_b - pad_t
    parts = [f'<line x1="{pad_l}" y1="{H - pad_b}" x2="{W}" y2="{H - pad_b}"/>']
    for frac in (0.5, 1.0):
        y = H - pad_b - plot_h * frac
        parts.append(f'<line x1="{pad_l}" y1="{y:.1f}" x2="{W}" y2="{y:.1f}" stroke-dasharray="2 4"/>'
                     f'<text x="{pad_l - 6}" y="{y + 4:.1f}" text-anchor="end">{round(peak * frac):,}</text>')
    label_every = max(1, n // 8)
    for i, r in enumerate(rows):
        h = max(1.0, plot_h * r["n"] / peak)
        x = pad_l + i * slot + 1
        y = H - pad_b - h
        rx = min(4, bw / 2)
        parts.append(f'<rect class="b" x="{x:.1f}" y="{y:.1f}" width="{bw:.1f}" height="{h:.1f}" rx="{rx:.1f}">'
                     f'<title>{_e(r["k"])}{":00" if bucket == "hour" else ""} UTC: {r["n"]:,} events</title></rect>')
        # square off the baseline end (rounded data-end only)
        parts.append(f'<rect class="b" x="{x:.1f}" y="{max(y, H - pad_b - rx):.1f}" width="{bw:.1f}" '
                     f'height="{min(h, rx):.1f}"/>')
        if i % label_every == 0:
            lbl = r["k"][5:].replace("T", " ") + ("h" if bucket == "hour" else "")
            parts.append(f'<text x="{x + bw / 2:.1f}" y="{H - 8}" text-anchor="middle">{_e(lbl)}</text>')
    return (f'<section class="card tl"><h2>Activity over time <span class="muted">(events per {bucket}, UTC)'
            f'</span></h2><svg viewBox="0 0 {W} {H}" role="img" aria-label="Events per {bucket}">'
            f'{"".join(parts)}</svg></section>')


def _ips(rows: list[dict]) -> str:
    body = "".join(
        f'<tr><td class="k">{_e(r["ip"])}</td><td>{_e(r["cc"] or "")}</td>'
        f'<td class="k">{_e(("AS" + str(r["asn"]) + " " + (r["as_org"] or "")) if r["asn"] else "")}</td>'
        f'<td class="n">{r["paths"]:,}</td><td class="n">{r["n"]:,}</td>'
        f'<td class="muted">{_e(r["first"][:16])} &rarr; {_e(r["last"][:16])}</td></tr>' for r in rows)
    return ('<section class="card"><h2>Top source IPs</h2><table><thead><tr><th>IP</th><th>CC</th>'
            '<th>ASN</th><th class="n">Paths</th><th class="n">Events</th><th>First &rarr; last seen</th>'
            f'</tr></thead><tbody>{body}</tbody></table></section>')


def _payloads(rows: list[dict]) -> str:
    if not rows:
        return '<section class="card"><h2>Exploit payloads</h2><p class="muted">None captured yet.</p></section>'
    body = "".join(
        f'<tr><td class="muted">{_e(r["ts"][:19])}</td><td class="k">{_e(r["src_ip"])}</td>'
        f'<td class="k">{_e(r["method"])} {_e(r["target"])[:400]}'
        + (f'<br><span class="muted">body: {_e(r["body"])}</span>' if r["body"] else "")
        + f'</td><td>{"".join(f"<span class=chip>{_e(t)}</span>" for t in json.loads(r["tags"] or "[]"))}</td></tr>'
        for r in rows)
    return ('<section class="card payloads"><h2>Recent exploit payloads</h2><table><thead><tr><th>Time (UTC)</th>'
            f'<th>Source</th><th>Request</th><th>Tags</th></tr></thead><tbody>{body}</tbody></table></section>')


def render(data: dict) -> str:
    s = data["summary"]
    tiles = [("Events", s["events"] or 0), ("Unique IPs", s["ips"] or 0),
             ("Countries", s["countries"] or 0), ("Unique paths", s["paths"] or 0),
             ("Login attempts", s["logins"] or 0)]
    tiles_html = "".join(f'<div class="tile"><div class="v">{v:,}</div><div class="l">{_e(k)}</div></div>'
                         for k, v in tiles)
    window = f'{_e((s["first"] or "")[:16])} &rarr; {_e((s["last"] or "")[:16])} UTC' if s["first"] else "no events"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<meta name="referrer" content="no-referrer">
<title>honeylure threat report</title><style>{CSS}</style></head>
<body><main>
<header><h1>honeylure threat report</h1>
<span class="muted">{window} &middot; generated {_e(data["generated"])}</span></header>
{SIM_BANNER if data.get("simulated") else ""}
<div class="tiles">{tiles_html}</div>
{_timeline(data["timeline"], data["bucket"])}
<div class="grid">
{_bars("Attack intent (tags)", data["tags"], "Tag")}
{_bars("Decoys triggered", data["traps"], "Trap")}
{_bars("Top requested paths", data["paths"], "Path")}
{_bars("Top User-Agents", data["user_agents"], "User-Agent")}
{_bars("Top countries", data["countries"], "Country")}
{_bars("Top networks (ASN)", data["asns"], "ASN")}
{_bars("Top credential pairs", data["credentials"], "username : password")}
</div>
<div class="grid">{_ips(data["ips"])}</div>
<div class="grid">{_payloads(data["payloads"])}</div>
<footer>All values are attacker-supplied and shown escaped. Do not visit URLs from this report;
defang IOCs (hxxp, [.]) before sharing.</footer>
</main></body></html>"""
