---
name: persistent-browser-auth-profile
description: "Use when an authenticated website must be accessed by automation but the existing Chrome session cannot be safely attached or decrypted. Build a persistent, site-isolated Chrome auth profile, export a least-privilege Netscape cookie jar through local ephemeral CDP, verify real access, and refresh without exposing cookie values."
version: 1.0.0
author: ZeroTian / Hermes Agent
license: MIT
platforms: [linux, windows]
metadata:
  hermes:
    tags: [chrome, cdp, authentication, cookies, wsl2, browser-automation, security]
---

# Persistent Browser Auth Profile

## Overview

Use a dedicated persistent Chrome profile as the encrypted source of website authentication, and export only the cookies required by a downstream CLI. This workflow is designed for WSL2 automation controlling Windows Chrome when a daily browser profile is already logged in but cannot be safely inspected.

The profile is persistent; CDP is temporary. Each site/account gets a separate profile. A successful export is not proof of authorization: completion requires a site login check and a real entitlement/content probe.

## When to use

Use this workflow when:

- automation needs authenticated cookies in Netscape format;
- an ordinary Chrome instance was not started with CDP;
- the running browser locks its Cookie SQLite database;
- HttpOnly session cookies are invisible to page JavaScript;
- Chrome App-Bound Encryption prevents external cookie decryption;
- a one-time interactive login may be acceptable, but repeated login is not.

Do not use it to bypass access controls, copy another user's session, or automate high-risk accounts such as banking, brokerage, primary email, or password managers without explicit justification and a stronger threat model.

## Why the existing Chrome session is unavailable

These are separate controls, not interchangeable errors:

1. **No late CDP attachment.** Chrome must expose CDP from process startup. A normal process cannot safely be retrofitted with a debugging port.
2. **Database locking.** A running Windows Chrome process can prevent tools from copying the Cookie SQLite database.
3. **HttpOnly isolation.** `document.cookie` cannot read HttpOnly authentication cookies.
4. **App-Bound Encryption.** Modern Chrome may reject decryption by external programs even when they run as the same Windows user and the browser is closed.
5. **Profile isolation.** A newly created `--user-data-dir` has no login state until it is bootstrapped or logged in.

Never report that the daily profile was accessed unless a real attachment or authenticated export proves it.

## Security contract

- Obtain explicit authorization for the target site/account and profile persistence.
- Use one profile per site/account. Never reuse one site's profile for another site.
- Bind CDP to `127.0.0.1` and use `--remote-debugging-port=0`.
- Discover the random endpoint through `DevToolsActivePort`.
- Suppress the WebSocket Origin header; never add `--remote-allow-origins=*`.
- Filter cookies by DNS label boundary. `evil.example.com` may match `example.com`; `evilexample.com` must not.
- Require syntactically valid registrable domains and reject ICANN/private public suffixes using the helper's bundled offline PSL snapshot.
- Never print cookie values, CDP payloads, Authorization headers, or raw browser errors.
- Preserve HttpOnly, normalize session expiry to Netscape `0`, and reject tab/newline corruption.
- Write Netscape jars atomically with mode `0600` inside a private, owned, non-symlink parent directory.
- Close the dedicated browser in `finally` and remove `DevToolsActivePort`.
- Delete temporary plaintext exports after verification.
- Treat the persistent Chrome profile and production Netscape jar as credentials.

## Decision tree

1. **Validate the existing Netscape jar.** Use the site's login-status API and one real protected-content probe. If both pass, keep it; do not refresh merely because a timestamp is old.
2. **Bootstrap from a valid jar.** If a valid jar exists but a durable profile does not, import only allowed-domain cookies into a new dedicated profile.
3. **Use the persistent profile.** If it exists, refresh to a private candidate file, then run both verification gates against that candidate.
4. **Interactive login.** If no valid source exists or the server revoked the session, open only the dedicated profile and let the account owner complete login/CAPTCHA/2FA. Close it before headless refresh.
5. **Promote only after proof.** Promote the candidate only after both gates pass. On either failure, delete the candidate, preserve the previous production jar, and do not label the job authenticated.

Cookie-name presence is only a structural check. It does not prove server-side login, subscription, membership, or paid-content access.

## Prerequisites

- WSL2 with `powershell.exe` and `wslpath` interop.
- Windows Google Chrome.
- Python 3.11+ and `uv`.
- Explicit authorization to persist the target account session.

The helper is [`scripts/persistent_site_auth_profile.py`](scripts/persistent_site_auth_profile.py). Run the commands below from the installed Skill/repository root so `uv` loads its `pyproject.toml` dependencies.

## Bootstrap from an authenticated Netscape jar

Run from WSL2:

```bash
uv run scripts/persistent_site_auth_profile.py bootstrap \
  --site example-account \
  --domain example.com \
  --required-cookie SESSION_ID \
  --required-cookie CSRF_TOKEN \
  --cookie-file /secure/path/example.cookies.txt
```

The helper discovers Windows LocalAppData and Chrome without hardcoded usernames. The default profile is:

```text
%LOCALAPPDATA%\Hermes\AuthProfiles\<site>
```

Bootstrap completion criteria:

- only allowed-domain cookies were imported;
- every required cookie name exists;
- Chrome closed cleanly;
- `DevToolsActivePort` was removed;
- a second, independent refresh after browser restart succeeds.

## Interactive login when no valid jar exists

Open the dedicated profile as a normal headed Chrome window. Do not use the daily profile and do not enable a broad fixed CDP port.

```powershell
$profile = "$env:LOCALAPPDATA\Hermes\AuthProfiles\example-account"
$chrome = "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"
Start-Process $chrome -ArgumentList @(
  "--user-data-dir=$profile",
  "--no-first-run",
  "https://example.com/login"
)
```

The account owner completes QR login, CAPTCHA, 2FA, or passkey interaction. Then close every window belonging to that dedicated profile before running refresh. Do not automate around an authentication challenge.

## Refresh a Netscape jar

Create a private candidate directory and refresh into it. The helper refuses world/group-writable or symlink parents:

```bash
candidate_dir="$(mktemp -d)"
chmod 700 "$candidate_dir"
uv run scripts/persistent_site_auth_profile.py refresh \
  --site example-account \
  --domain example.com \
  --required-cookie SESSION_ID \
  --required-cookie CSRF_TOKEN \
  --candidate-file "$candidate_dir/example.cookies.txt"
```

The helper launches the dedicated profile headlessly, uses an ephemeral local CDP endpoint, exports only allowed-domain cookies to the candidate, and proves Chrome cleanup before reporting success. It does not touch the production jar.

Run the site login-status and real entitlement probes against the candidate. If both pass, promote it:

```bash
uv run scripts/persistent_site_auth_profile.py promote \
  --site example-account \
  --domain example.com \
  --required-cookie SESSION_ID \
  --required-cookie CSRF_TOKEN \
  --candidate-file "$candidate_dir/example.cookies.txt" \
  --cookie-file /secure/path/example.cookies.txt \
  --login-verified \
  --entitlement-verified
rmdir "$candidate_dir"
```

The boolean flags are assertions by the orchestrator that the external probes really passed; they are not substitutes for running those probes. Promotion revalidates candidate ownership, mode, domains, and required names before atomically replacing production.

Refresh completion criteria:

1. Refresh exits successfully without printing values and leaves no dedicated Chrome/CDP process.
2. Site login-status API reports authenticated for the candidate.
3. A real protected resource or entitlement probe succeeds for the candidate.
4. Promotion succeeds only with both explicit verification assertions.
5. The candidate is deleted; the private candidate directory is removed.
6. Failure before promotion leaves the previous production jar unchanged.

## Concurrency and cookie-jar writers

`yt-dlp` and similar consumers may rewrite their cookie jar when they exit. Replacing the file while an old consumer is running can lose the new session.

Use one of these safe patterns:

- **Before-batch refresh:** refresh and validate before starting consumers.
- **Proven item boundary:** every process that opened the canonical jar must exit permanently before promotion. A paused parent may be resumed only when it is a non-consuming orchestrator that never opens, reads, or writes that jar.
- **Separate immutable input:** give consumers a per-run copy and keep the profile export as the canonical source.

Never kill a current media job merely to create a jar boundary, and never assume an atomic replace prevents a later process from overwriting the new inode. Prefer disposable per-run cookie copies so consumers never write the canonical jar.

## Windows profile ACL

After bootstrap and restart verification, restrict the profile to the current Windows user and SYSTEM:

```powershell
$p = "$env:LOCALAPPDATA\Hermes\AuthProfiles\example-account"
icacls.exe $p /inheritance:r
icacls.exe $p /grant:r "${env:USERNAME}:(OI)(CI)F" "SYSTEM:(OI)(CI)F"
```

Read back the ACL and require inheritance protection plus only the intended principals. Do not apply these commands to a daily Chrome profile or an unverified path.

## Bilibili adapter example

A sanitized real failure had a Netscape jar containing expected cookie names, but Bilibili `/x/web-interface/nav` returned `code=-101` and `isLogin=false`; protected metadata requests failed. After a dedicated profile refresh, the API returned `isLogin=true` and a charging-content metadata probe succeeded.

Adapter parameters:

```bash
uv run scripts/persistent_site_auth_profile.py refresh \
  --site bilibili \
  --domain bilibili.com \
  --required-cookie SESSDATA \
  --required-cookie bili_jct \
  --required-cookie DedeUserID \
  --candidate-file /private/candidate-dir/bilibili.cookies.txt
```

Verification must use both:

- `https://api.bilibili.com/x/web-interface/nav` with a browser-like User-Agent and Bilibili Referer;
- a real `yt-dlp --dump-single-json` probe for content requiring the intended account entitlement.

Do not print the API response wholesale, account identifiers, titles that reveal private activity, or the cookie path/value.

## Adapting to another website

Create a separate site adapter with:

| Adapter element | Requirement |
|---|---|
| Profile name | Unique per site and account |
| Domains | Minimal label-safe suffix set |
| Required names | Structural cookies only; never values |
| Login gate | Official authenticated status endpoint or equivalent |
| Entitlement gate | Real resource representative of required access |
| Renewal | Site-specific; profile persistence cannot reverse revocation |
| Cleanup | Close browser, remove marker and temporary plaintext |

This pattern may not eliminate reauthentication when the site uses server-side revocation, device/IP/User-Agent binding, rotating refresh tokens, WebAuthn/passkeys, step-up authentication, or aggressive anti-bot controls.

## Failure handling

- **Cookie DB locked:** do not force-copy; use the dedicated profile.
- **DPAPI/App-Bound decrypt failure:** do not weaken Windows security; bootstrap or log into the dedicated profile through Chrome.
- **Login API says unauthenticated:** delete the candidate and preserve the previous production jar; require interactive login before another refresh.
- **Entitlement probe fails:** distinguish wrong account, expired membership, regional restriction, anti-bot response, and removed content.
- **CDP fails:** report method and numeric code only; never persist the raw response.
- **Consumer is active:** wait for a proven safe boundary rather than racing its jar writeback.
- **Cleanup fails:** keep the task incomplete and report the exact non-secret artifact/process that remains.

## Verification checklist

- [ ] Explicit site/account authorization obtained
- [ ] Daily Chrome profile left untouched
- [ ] Dedicated profile path is site/account-specific
- [ ] CDP uses loopback plus random port
- [ ] No wildcard remote origins
- [ ] Allowed domains use DNS label boundaries
- [ ] Cookie values absent from logs/errors/tests
- [ ] Netscape output is atomic and mode `0600`
- [ ] Candidate parent is private, owned, and not a symlink
- [ ] Bootstrap survived close and restart
- [ ] Login-status gate passed
- [ ] Real entitlement/content probe passed
- [ ] Candidate promoted only after both gates
- [ ] Consumer writeback race excluded
- [ ] Profile ACL restricted
- [ ] Dedicated Chrome and marker cleaned up
- [ ] Temporary plaintext exports deleted

## Common pitfalls

1. Treating unexpired `SESSDATA` or another session cookie as proof of server-side login.
2. Matching domains with raw `endswith`, which accepts attacker-controlled lookalikes.
3. Accepting a public suffix or malformed cookie host as an export scope.
4. Reusing the daily Chrome profile or a single profile across multiple sites.
5. Binding a fixed CDP port to all interfaces or enabling wildcard origins.
6. Logging a CDP error payload that contains cookie data.
7. Refreshing a jar while an old `yt-dlp` process can overwrite it at exit.
8. Claiming success after export without a real protected-content probe.
9. Deleting the persistent profile after every refresh, which forces repeated login.
10. Assuming profile persistence can bypass server revocation, 2FA, passkeys, or account policy.
