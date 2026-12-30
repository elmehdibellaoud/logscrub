# logscrub

Fast, zero-dependency CLI tool to **deterministically redact secrets, credentials, and PII** from logs, `.env` files, configs, and terminal output before pasting them into AI chats, GitHub issues, or Slack.

Unlike naive `***` redactors that destroy debugging context, `logscrub` replaces identical values with consistent placeholders (`<IP_1>`, `<EMAIL_1>`, `<JWT_1>`) so you can still trace requests, correlate hosts, and debug production incidents safely—and even restore the original values locally with `--unscrub`.

## Before & After

**Input (`app.log`):**
```text
2026-12-30 INFO req from 10.0.4.12 user=alice@acme.io Authorization: Bearer eyJhbGciOi...
2026-12-30 INFO db connect postgres://admin:sup3rS3cret!@10.0.4.50:5432/prod
2026-12-30 WARN retry from 10.0.4.12 user=alice@acme.io (listening on 127.0.0.1:8080)
```

**Output (`cat app.log | logscrub --stats`):**
```text
2026-12-30 INFO req from <IP_1> user=<EMAIL_1> Authorization: Bearer <JWT_1>
2026-12-30 INFO db connect postgres://<DB_CRED_1>@<IP_2>:5432/prod
2026-12-30 WARN retry from <IP_1> user=<EMAIL_1> (listening on 127.0.0.1:8080)
```
```text
logscrub: 7 redactions (5 unique secrets)
  db_url  1
  email   2
  ip      3
  jwt     1
```

## Features

- **Zero external dependencies** — pure Go standard library, single static binary, streams arbitrarily large files and long lines.
- **Correlation-preserving placeholders** — repeated secrets map to the same token (`<IP_1>`, `<SECRET_2>`), keeping stack traces and logs debuggable.
- **Cross-run deterministic hashing (`--style hash`)** — redact logs across separate days with consistent salted tags (`<IP:a1b2c3d4>`).
- **Reversible local round-trip (`--map-out` / `--unscrub`)** — save a `0600` local mapping file to restore sanitized output or diffs after getting help.
- **CI secret check mode (`--check`)** — exits `1` when secrets are found and reports `file:line` findings (human-readable or `--json`) without printing raw secrets.
- **Smart false-positive suppression** — validates JWT headers, Luhn + BIN prefixes for credit cards, `netip.ParseAddr` for IPv4/IPv6 (ignores `v1.2.3.4`, `127.0.0.1`, `::1` by default), and ignores env placeholders (`${DB_PASS}`, `changeme`).
- **Multiline PEM support** — cleanly collapses entire `BEGIN ... PRIVATE KEY` blocks into `<PEM_KEY_1>`.
- **Extensible** — ad-hoc `--rule NAME=REGEX`, `--allow` allowlists, category filters (`--only` / `--exclude`), opt-in Shannon entropy detection (`--entropy`), and JSON config files (`--config`).

## Installation

### With Go
```bash
go install github.com/elmehdibellaoud/logscrub/cmd/logscrub@latest
```

### From Source
```bash
git clone https://github.com/elmehdibellaoud/logscrub.git
cd logscrub
make build
# Binary is created at ./logscrub
```

## Usage

```bash
# Stream from stdin
cat app.log | logscrub

# Scrub files and print summary stats to stderr
logscrub --stats app.log error.log > clean.log

# Scrub files in place (atomic temp file + rename, preserves file permissions)
logscrub -i prod.log .env.backup

# Save a local mapping file (chmod 0600) and later restore original values
logscrub --map-out scrub.map.json app.log > clean.log
logscrub --unscrub scrub.map.json clean.log > restored.log

# Cross-session deterministic hash tags
logscrub --style hash --salt "$LOGSCRUB_SALT" app.log

# CI / pre-commit check (exits 1 if any secrets are detected)
logscrub --check config/app.yaml
logscrub --check --json logs/sample.log

# Filter categories or enable strict mode (entropy + loopback IPs)
logscrub --only jwt,cloud_key,kv_secret app.log
logscrub --exclude ip,email app.log
logscrub --strict app.log

# Ad-hoc allowlist and custom regex rules
logscrub --allow 10.0.0.1 --rule TENANT='TENANT-[0-9]{6}' app.log

# List all built-in rules and categories
logscrub --list-rules
```

## Built-in Detection Categories

| Category | Tag(s) | What it catches |
| --- | --- | --- |
| `pem` | `PEM_KEY` | Multiline and single-line/escaped PEM private key blocks |
| `db_url` | `DB_CRED` | `user:password` credentials inside Postgres, MySQL, MongoDB, Redis, AMQP, HTTP(S) URLs |
| `jwt` | `JWT` | JSON Web Tokens (header base64url + JSON verified) |
| `cloud_key` | `AWS_KEY`, `GITHUB_TOKEN`, `SLACK_TOKEN`, `STRIPE_KEY`, `GCP_KEY`, `API_KEY`, `HF_TOKEN`, `NPM_TOKEN`, `PYPI_TOKEN` | Provider-specific API keys and access tokens |
| `auth_header` | `AUTH_TOKEN`, `API_KEY` | HTTP `Authorization` (`Bearer`, `Basic`, `Token`, `ApiKey`) and `X-API-Key` / `X-Auth-Token` headers |
| `kv_secret` | `SECRET` | Quoted and unquoted `password`, `secret`, `api_key`, `access_token`, etc. in `.env`, JSON, YAML, logfmt, and query strings |
| `email` | `EMAIL` | Email addresses |
| `credit_card` | `CARD` | Payment card numbers (BIN prefix + Luhn checksum verified) |
| `ip` | `IP`, `IPV6` | IPv4 and IPv6 addresses (skips `127.0.0.1`, `0.0.0.0`, `::1` unless `--redact-loopback` / `--strict`) |
| `mac` | `MAC` | MAC hardware addresses |
| `entropy` | `HIGH_ENTROPY` | *(Opt-in via `--entropy` / `--strict`)* High-entropy standalone tokens (default >= 4.5 bits/char) |

## Configuration File (`--config`)

```json
{
  "style": "placeholder",
  "exclude": ["mac"],
  "allow": ["10.0.0.1", "ops@example.com"],
  "allow_patterns": ["^192\\.168\\.1\\."],
  "enable_entropy": false,
  "entropy_threshold": 4.5,
  "redact_loopback": false,
  "custom_rules": [
    {
      "name": "internal_customer_id",
      "tag": "CUSTOMER",
      "pattern": "CUST-[0-9]{6}"
    }
  ]
}
```

## Security Note

If you use `--map-out`, the generated JSON mapping file contains the raw original secrets. `logscrub` writes it with `0600` permissions, and you should never commit mapping files to version control.

## License

MIT — see [LICENSE](LICENSE).
