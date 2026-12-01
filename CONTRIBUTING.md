# Contributing to NexGuard

Thank you for contributing to NexGuard! NexGuard is a local-first Linux server security panel designed so server telemetry stays on the host and administrators can read system state in seconds.

## Before You Contribute (Star Requirement)

Before requesting assignment on an issue or opening a pull request, please **star this repository** on GitHub.

- **Claiming an issue:** Issue claims are verified against repository stargazers before assignment. Star the repo first, then comment on the issue with a brief summary of your approach.
- **Pull requests:** External pull requests are automatically checked by [`.github/workflows/star-check.yml`](.github/workflows/star-check.yml) (`star-check`).

## Local Development Setup

Requires Python 3.12+ (CI runs Python 3.12; also tested on 3.13).

```bash
git clone https://github.com/m3lonxd/nexguard.git
cd nexguard
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt pytest httpx
```

Create a local admin account (minimum password length is 12 characters) and run the development server:

```bash
.venv/bin/python -m nexguard create-admin <username>
.venv/bin/python -m nexguard run
```

By default, the panel binds to `127.0.0.1:8787` and stores state in `~/.local/share/nexguard`. You can override these for local testing:

- `NEXGUARD_HOST` (default `127.0.0.1`)
- `NEXGUARD_PORT` (default `8787`)
- `NEXGUARD_DATA` (default `~/.local/share/nexguard`)
- `NEXGUARD_COWRIE_LOG` (optional path to a Cowrie JSON log)

## Running Tests

Run the full test suite before committing:

```bash
.venv/bin/python -m pytest -q
```

Test guidelines:

- **100% offline**: Tests must never make real network requests or depend on host-level `/proc`, `systemd`, `sshd`, or `nftables` state. Use `monkeypatch` or fake host/transport wrappers (see `tests/conftest.py` and `tests/test_checks.py`).
- **Isolated state**: Redirect `config.DATA_DIR`, `config.DB_PATH`, and `config.SECRET_FILE` to `tmp_path` (or use the `env` fixture) so tests never read or write `~/.local/share/nexguard`.
- **CI alignment**: GitHub Actions (`.github/workflows/ci.yml`) runs `pytest -q` on pull requests and pushes to `main`.

## Privacy and No-Outbound-Data Rules

NexGuard's core promise is that server data does not leave the machine silently:

- **Local GeoIP & ASN lookups**: IP-to-country, ASN, and Tor exit lookups run locally against `geo.db` (`nexguard/geoip.py`). Never send server connection IPs, log lines, or host metrics to third-party SaaS analytics or external lookup APIs in the background.
- **Explicit opt-in for external requests**: Outbound calls (such as Telegram/webhook alerts in `nexguard/notify.py`, manual RDAP lookups in `nexguard/abuse.py`, upstream ISP filtering notices, or Cloudflare defense mode) must run only when explicitly configured or initiated by the user.
- **Protect secrets**: Never echo API tokens, webhook URLs, passwords, or session secrets into rendered HTML, logs, error messages, or signed session cookies (`flash`).
- **Unprivileged panel & no silent system mutations**: The web panel runs unprivileged (`127.0.0.1`). Audit checks suggest remediation commands rather than applying them automatically; privileged actions remain isolated in `deploy/` helpers and require explicit confirmation.

## CSP, Templates, and UI Guidelines

`nexguard/app.py` enforces a strict Content Security Policy on all responses:

```text
default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'
```

Follow these rules in templates (`nexguard/templates/`), server-rendered HTML/SVG (`nexguard/charts.py`), and static assets (`nexguard/static/`):

- **No inline scripts or event handlers**: Never write `<script>...</script>` blocks or inline `on*=` attributes in Jinja2 templates or Python string builders. Put all JavaScript in `nexguard/static/`.
- **No inline styles or external CDNs**: Never emit `style="..."` attributes or reference external stylesheets, fonts, or scripts. Use CSS classes in the single local stylesheet.
- **Escape untrusted data**: Treat log lines, usernames, hostnames, RDAP fields, and chart labels/units as untrusted. Rely on Jinja2 autoescaping or `markupsafe.escape` in Python, and use `textContent` (never `innerHTML`) in client-side JS.
- **CSRF & auth guards**: Protect every state-changing endpoint with `require_user` and `require_csrf` (`nexguard/app.py`), and return `Cache-Control: no-store` on authenticated responses.
- **Product honesty & accessibility**: Keep the UI in Turkish without emojis (use SVG icons), pair status colors with explicit text labels, and document module limits plainly (e.g., the live map shows TCP connections only).

## Pull Request Checklist

- Keep changes focused and atomic.
- Verify `pytest -q` passes with no network calls or left-behind temporary files.
- Confirm new templates or SVG helpers contain no inline `<script>` tags or `style=` attributes.
- For security vulnerabilities, follow `SECURITY.md` and report privately instead of opening a public issue.
