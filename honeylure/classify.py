"""Rule-based tagging of requests so the logs are searchable by intent.

Tags are deliberately coarse ("what was the bot trying?") and computed on a
URL-decoded copy of the request, so `%2e%2e%2f` and `../` tag the same way.
Matching is done on bounded input to keep regex cost predictable.
"""

from __future__ import annotations

import re
from urllib.parse import unquote_plus

MAX_SCAN = 8192

RULES: list[tuple[str, re.Pattern]] = [
    ("log4shell", re.compile(r"\$\{\s*(jndi|\$\{|lower:|upper:|env:)", re.I)),
    ("sqli", re.compile(
        r"(union(\s|/\*.*?\*/|\+)+(all(\s|\+)+)?select|'\s*or\s*'?\d+'?\s*=\s*'?\d"
        r"|\bsleep\s*\(\s*\d|benchmark\s*\(|information_schema|waitfor\s+delay)", re.I)),
    ("path_traversal", re.compile(r"(\.\./|\.\.\\|/\.\.;/)")),
    ("lfi", re.compile(r"(/etc/(passwd|shadow|hosts)|/proc/self/|win\.ini|php://(filter|input)"
                       r"|file://|expect://|data://text)", re.I)),
    ("cmd_injection", re.compile(
        r"([;|`]|\$\(|&&)\s*(wget|curl|nc|ncat|bash|sh|busybox|chmod|id|uname|whoami|cat|echo|tftp|python\d?|perl)\b",
        re.I)),
    ("ssti", re.compile(r"\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=\s*\d+\s*\*")),
    ("xss", re.compile(r"(<script|onerror\s*=|onload\s*=|javascript:|<svg[^>]*on\w+=)", re.I)),
    ("php_exploit", re.compile(r"(allow_url_include|auto_prepend_file|eval-stdin\.php|\?-d\+|"
                               r"call_user_func|think\\app|invokefunction)", re.I)),
    ("iot_exploit", re.compile(r"(/cgi-bin/|/boaform/|/GponForm|/HNAP1|/shell\?|setup\.cgi|"
                               r"/goform/|/tmUnblock\.cgi|/device\.rsp|mozi\.[am])", re.I)),
    ("secret_hunting", re.compile(
        r"/(\.env(\.\w+)?$|\.git/|\.svn/|\.hg/|\.aws/|\.ssh/|\.docker/|\.npmrc|\.DS_Store|"
        r"(wp-)?config(uration)?\.(php|json|ya?ml|bak|old|inc)|settings\.py|"
        r"[\w-]*backup[\w.-]*|[\w-]+\.(sql|bak|old|swp|zip|tar\.gz|tgz)$|id_rsa|credentials)", re.I)),
    ("admin_probe", re.compile(
        r"/(admin|administrator|login|wp-login\.php|wp-admin|phpmyadmin|pma|myadmin|"
        r"manager/html|console|dashboard|panel|cpanel|webadmin|user/login)", re.I)),
    ("cms_probe", re.compile(r"/(wp-(content|includes|json)|xmlrpc\.php|joomla|drupal|"
                             r"vendor/phpunit|magento|typo3|laravel|_ignition|actuator|solr)", re.I)),
    ("api_probe", re.compile(r"/(api|v\d|graphql|swagger|openapi|rest)(/|$|\.json)", re.I)),
]

SCANNER_UA = re.compile(
    r"(zgrab|masscan|nmap|nuclei|sqlmap|nikto|gobuster|dirbuster|feroxbuster|ffuf|wpscan|"
    r"censys|shodan|expanse|internet-measurement|leakix|l9explore|onyphe|netcraft|"
    r"python-requests|python-urllib|aiohttp|go-http-client|curl/|wget/|libwww|"
    r"httpclient|okhttp|java/|fasthttp|scanner|bot\b|crawler|spider)", re.I)


def _normalise(text: str) -> str:
    text = text[:MAX_SCAN]
    # decode twice: bots love double-encoding (%252e -> %2e -> .)
    return unquote_plus(unquote_plus(text))


def classify(method: str, target: str, body: str, user_agent: str | None,
             headers: dict | None = None) -> list[str]:
    """Return a sorted list of intent tags for one request."""
    tags: set[str] = set()
    path_part = _normalise(target)
    full = path_part + "\n" + _normalise(body or "")
    if headers:
        # header-borne payloads (log4shell in User-Agent / X-Api-Version, etc.)
        full += "\n" + "\n".join(str(v)[:1024] for v in headers.values())

    for tag, rx in RULES:
        haystack = path_part.split("?", 1)[0] if tag in ("secret_hunting", "admin_probe",
                                                       "cms_probe", "api_probe") else full
        if rx.search(haystack):
            tags.add(tag)

    if target.startswith(("http://", "https://")) or method == "CONNECT":
        tags.add("proxy_probe")
    if not user_agent:
        tags.add("no_user_agent")
    elif SCANNER_UA.search(user_agent):
        tags.add("scanner_ua")
    if method not in ("GET", "POST", "HEAD"):
        tags.add("unusual_method")
    return sorted(tags)
