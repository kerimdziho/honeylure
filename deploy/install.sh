#!/usr/bin/env bash
# Native (no Docker) install on a Debian/Ubuntu-style systemd host.
#
#   sudo ./deploy/install.sh            # install or upgrade
#   sudo ./deploy/install.sh --uninstall
#
# Layout it creates:
#   /opt/honeylure/                code + venv      (root-owned, read-only to services)
#   /etc/honeylure/*.env           configuration    (root-owned, 0640)
#   /var/log/honeylure/            JSONL evidence   (user honeylure, created by systemd)
#   /var/lib/honeylure-analyzer/   SQLite + reports (user honeylure-analyzer)
set -euo pipefail

PREFIX=/opt/honeylure
ETC=/etc/honeylure
UNIT_DIR=/etc/systemd/system
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

[[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }

if [[ "${1:-}" == "--uninstall" ]]; then
  systemctl disable --now honeylure.service honeylure-analyze.timer 2>/dev/null || true
  rm -f "$UNIT_DIR"/honeylure.service "$UNIT_DIR"/honeylure-analyze.{service,timer}
  systemctl daemon-reload
  rm -rf "$PREFIX"
  echo "Removed code and units. Kept evidence + config: /var/log/honeylure /var/lib/honeylure-analyzer $ETC"
  echo "Delete users manually if wanted: userdel honeylure; userdel honeylure-analyzer"
  exit 0
fi

command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || { echo "python >= 3.10 required" >&2; exit 1; }
python3 -m venv --help >/dev/null 2>&1 || { echo "install python3-venv first" >&2; exit 1; }

echo "[1/5] service users"
id honeylure >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent \
  --shell /usr/sbin/nologin honeylure
id honeylure-analyzer >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent \
  --shell /usr/sbin/nologin --groups honeylure honeylure-analyzer
usermod -aG honeylure honeylure-analyzer

echo "[2/5] code + virtualenv in $PREFIX"
install -d -m 0755 -o root -g root "$PREFIX"
rm -rf "$PREFIX/honeylure"
cp -r "$SRC/honeylure" "$PREFIX/honeylure"
find "$PREFIX/honeylure" -name __pycache__ -prune -exec rm -rf {} +
[[ -x "$PREFIX/venv/bin/python" ]] || python3 -m venv "$PREFIX/venv" \
  || python3 -m venv --without-pip "$PREFIX/venv"
# The app is stdlib-only. Optional offline enrichment:  $PREFIX/venv/bin/pip install maxminddb
# Make the package importable from the venv without pip (keeps installs offline-friendly).
SITE="$("$PREFIX/venv/bin/python" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"
echo "$PREFIX" > "$SITE/honeylure.pth"
chown -R root:root "$PREFIX"
chmod -R go-w "$PREFIX"

echo "[3/5] configuration in $ETC"
install -d -m 0750 -o root -g honeylure "$ETC"
[[ -f "$ETC/honeylure.env" ]] || install -m 0640 -o root -g honeylure "$SRC/deploy/systemd/honeylure.env.example" "$ETC/honeylure.env"
[[ -f "$ETC/analyzer.env" ]]  || install -m 0640 -o root -g honeylure "$SRC/deploy/systemd/analyzer.env.example" "$ETC/analyzer.env"

echo "[4/5] systemd units"
install -m 0644 "$SRC"/deploy/systemd/honeylure.service "$UNIT_DIR/"
install -m 0644 "$SRC"/deploy/systemd/honeylure-analyze.service "$UNIT_DIR/"
install -m 0644 "$SRC"/deploy/systemd/honeylure-analyze.timer "$UNIT_DIR/"
systemctl daemon-reload
systemctl enable --now honeylure.service honeylure-analyze.timer

echo "[5/5] egress lockdown (nftables)"
if command -v nft >/dev/null; then
  nft list table inet honeylure >/dev/null 2>&1 && nft delete table inet honeylure
  nft -f "$SRC/deploy/firewall/nftables-honeylure.nft"
  echo "      loaded. Persist it by including the file from /etc/nftables.conf"
else
  echo "      nft not found: install nftables and load deploy/firewall/nftables-honeylure.nft" >&2
fi

systemctl --no-pager --lines=5 status honeylure.service || true
cat <<EOF

Done.
  Live events : sudo tail -f /var/log/honeylure/events.jsonl
  Quick stats : sudo -u honeylure-analyzer HONEYLURE_LOG_DIR=/var/log/honeylure $PREFIX/venv/bin/python -m honeylure top
  Report now  : sudo systemctl start honeylure-analyze.service
                -> /var/lib/honeylure-analyzer/reports/report.html
  Audit       : systemd-analyze security honeylure.service
EOF
