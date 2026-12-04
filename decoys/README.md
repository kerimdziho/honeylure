# Decoy overrides (canary tokens)

Files placed here replace the built-in decoy content. The directory is mounted read-only into the container at `/decoys`. On a native install, set `HONEYLURE_DECOY_DIR`.

| File name | Served at |
|---|---|
| `env` | `/.env` |
| `git_config` | `/.git/config` |
| `git_HEAD` | `/.git/HEAD` |
| `git_logs_HEAD` | `/.git/logs/HEAD` |
| `robots.txt` | `/robots.txt` |

**Why:** a real canary token alerts you when an attacker *uses* the stolen secret, not just when they read it. Examples are an AWS key from canarytokens.org placed in `env`, or a unique URL placed in `git_config`.

Everything in this folder except this README is git-ignored. **Never commit tokens.**
