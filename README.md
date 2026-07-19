# Persistent Browser Auth Profile Skill

A standalone Hermes Skill for maintaining site-isolated Windows Chrome authentication profiles from WSL2 and exporting least-privilege Netscape cookie jars through temporary local CDP.

## Why

Modern Chrome prevents casual extraction from a daily browser profile through database locks, HttpOnly cookies, and App-Bound Encryption. This Skill uses a separate persistent profile instead of weakening those controls.

## Install

Clone directly into the Hermes skills directory:

```bash
git clone https://github.com/ZeroTian/browser-auth-profile-skill.git \
  ~/.hermes/skills/persistent-browser-auth-profile
```

Start a new Hermes session, then ask for a persistent browser auth profile or a safe Netscape cookie refresh.

## Contents

- [`SKILL.md`](SKILL.md) — operational workflow, safety boundaries, verification gates
- [`scripts/persistent_site_auth_profile.py`](scripts/persistent_site_auth_profile.py) — WSL2/Windows Chrome CDP helper
- [`tests/test_persistent_site_auth_profile.py`](tests/test_persistent_site_auth_profile.py) — offline security and format tests

## Development

```bash
uv run --with 'pytest>=8,<10' pytest -q
uv run python -m py_compile \
  scripts/persistent_site_auth_profile.py
```

No test accesses a real browser, profile, network service, or credential file.

## Scope

The helper provides profile bootstrap, candidate refresh, and verified candidate promotion. It never overwrites a production jar during refresh. Every website still needs site-specific login and entitlement probes before promotion. Persistent profiles do not bypass session revocation, 2FA, passkeys, device binding, or anti-bot controls.

## License

MIT
