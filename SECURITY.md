# Security, isolation & legal notes

A honeypot is an invitation to be attacked. These rules keep that invitation from becoming a liability for you, your provider, or third parties.

## 1. Threat model

| Asset | Threat | Control |
|---|---|---|
| Host running the sensor | Bug in the sensor leads to code execution | Stdlib-only code, no `eval`/`exec`/`subprocess`/file paths from input; non-root; read-only rootfs (Docker) or `ProtectSystem=strict` (systemd); dropped capabilities; syscall filter |
| Third parties on the internet | Compromised sensor used to scan, DDoS or host malware | **Egress blocked** for the sensor (`DOCKER-USER` rule or nftables `skuid`); no file upload decoys; nothing attacker-supplied is ever served back |
| Your real infrastructure | Lateral movement from the honeypot | Dedicated VPS/VM with **no** credentials, SSH keys, VPN or cloud metadata access to anything else; ICC disabled on the Docker bridge |
| Availability | Floods and slowloris | 64-connection limiter, 10 s socket timeout, 64 KB body cap, CPU/RAM/PID limits, log rotation |
| Evidence | Tampering, disk exhaustion | Append-only JSONL with size rotation; analyzer mounts logs read-only |
| You (the analyst) | Stored XSS in reports from attacker payloads | All values HTML-escaped; report CSP `default-src 'none'` blocks every script |

## 2. Isolation checklist (do this before going public)

- [ ] **Dedicated host.** Use a cheap VPS or VM created only for this. No personal or company data, no reused SSH keys, no cloud IAM role. On cloud VMs, block the metadata service (`169.254.169.254`) from the sensor. The egress rules already do this.
- [ ] **Move real SSH** to a non-standard port, key-only, restricted to your IP with a firewall allow-list.
- [ ] **Egress blocked.** Run `deploy/firewall/docker-egress-lockdown.sh` (Docker) or load `nftables-honeylure.nft` (native), then verify that an outbound connection from the sensor times out.
- [ ] **Only one port exposed**: the decoy's (80, or 8080). Check with `ss -tlnp` and an external `nmap`.
- [ ] **Unattended upgrades** on the host. Rebuild the image regularly (`docker compose build --pull`).
- [ ] **Monitoring.** Watch disk usage of `data/` (or `/var/log/honeylure`) and get alerted if the sensor stops.
- [ ] **Kill switch.** Know how to take it down fast: `docker compose down` / `systemctl stop honeylure`.
- [ ] **Never use `HONEYLURE_TRUST_PROXY=true`** unless a reverse proxy you control sits in front. Otherwise anyone can spoof their source IP in your logs.

## 3. Hosting provider & law

- **Read your provider's Acceptable Use Policy.** Most VPS providers allow passive honeypots; some forbid them or ask you to tell them first. Abuse complaints *about* your IP (because bots list it) are possible. Keep this README handy to explain.
- **Passive only.** Never "hack back", scan, or interact with attacker infrastructure, and never fetch URLs found in payloads from your own network. Hand samples to sandboxed services (VirusTotal, urlscan.io, abuse.ch) if needed.
- **Personal data.** IP addresses, and possibly credentials that real people typed, can be personal data (for example under GDPR in the EU/EEA, and similar laws elsewhere). Collect the minimum, set a retention period (e.g. 90 days), consider `HONEYLURE_LOG_PASSWORDS=false`, and publish only aggregates or redacted samples.
- **Decoy credentials** must never work anywhere real. The built-in ones are obviously fake (`HONEYLURE-DECOY-…`, `.invalid` domains, RFC 5737 IPs). For alerting, use purpose-built canary tokens, not real keys.
- Laws on running honeypots and intercepting traffic vary by country. This document is not legal advice.

## 4. GitHub Terms of Service & Acceptable Use

GitHub explicitly permits security research content, but these rules keep the repository compliant and clean:

1. **Do not commit captured data.** `data/`, `demo/`, `*.jsonl`, `*.db` and `decoys/*` are git-ignored. Raw logs contain third-party IPs, credentials and live malware URLs.
2. **No active malware or exploit delivery.** GitHub's Acceptable Use Policies forbid using the platform to deliver malicious executables or as attack infrastructure (for example, command-and-control). Never commit downloaded payloads or droppers, even zipped. Reference them by **hash** only.
3. **Defang every IOC** in write-ups: `hxxp://198.51.100[.]7/x.sh`, `evil[.]example`. This prevents accidental clicks and auto-linking.
4. **Do not run the honeypot on GitHub infrastructure.** GitHub Actions, Codespaces and Pages are not for hosting internet-facing services or for activity unrelated to building and testing software. CI here only runs tests and a localhost smoke test.
5. **No real secrets, even fake-looking ones that match real formats.** The decoys avoid provider key formats so they don't trigger secret scanning. If you add canary tokens, keep them in `decoys/` (ignored) and never push them.
6. **Do not doxx.** Publish ASN/country-level aggregates. If you name an IP, frame it as an observation with a timestamp. Do not attribute it to a person or company without evidence.

## 5. Reporting a vulnerability in honeylure

If you find a way to make the sensor execute code, read files, reflect content or make outbound connections, please open a private security advisory on the repository rather than a public issue.
