#!/usr/bin/env bash
# Block all NEW outbound connections from the honeypot's Docker network.
#
# Replies to inbound connections (ESTABLISHED/RELATED) still flow, so the
# sensor keeps answering bots, but even a hypothetical compromise could not
# download a second stage, scan others, or phone home.
#
# Docker evaluates the DOCKER-USER chain before its own rules, which is the
# supported place for user policy. Re-run after every reboot (or persist it
# with iptables-persistent / netfilter-persistent save).
set -euo pipefail

SUBNET="${1:-172.31.250.0/24}"     # must match networks.dmz in docker-compose.yml
BRIDGE="${2:-br-honeylure}"

if [[ $EUID -ne 0 ]]; then echo "run as root" >&2; exit 1; fi

add() { iptables -C DOCKER-USER "$@" 2>/dev/null || iptables -I DOCKER-USER "$@"; }

# Order matters: -I inserts at the top, so add the DROP first, then the ACCEPT above it.
add -s "$SUBNET" -i "$BRIDGE" -m conntrack --ctstate NEW -j LOG --log-prefix "honeylure-egress-drop: " --log-level 4
iptables -C DOCKER-USER -s "$SUBNET" -i "$BRIDGE" -m conntrack --ctstate NEW -j DROP 2>/dev/null \
  || iptables -I DOCKER-USER 2 -s "$SUBNET" -i "$BRIDGE" -m conntrack --ctstate NEW -j DROP
add -s "$SUBNET" -i "$BRIDGE" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

echo "Egress from $SUBNET ($BRIDGE) is now blocked. Current DOCKER-USER chain:"
iptables -L DOCKER-USER -n -v --line-numbers

cat <<'EOF'

Verify (should FAIL / time out):
  docker exec honeylure-sensor python -c "import socket; socket.create_connection(('1.1.1.1',443),3)"
EOF
