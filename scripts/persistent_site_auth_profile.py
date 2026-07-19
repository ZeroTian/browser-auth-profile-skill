#!/usr/bin/env python3
"""Manage site-isolated persistent Chrome auth profiles from WSL2.

Cookie values are treated as secrets: they are held only in memory or in the
explicitly requested Netscape jar and are never included in logs or errors.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from tldextract import TLDExtract
import websocket


class AuthProfileError(RuntimeError):
    """Safe, user-facing failure without credential material."""


class CookieFormatError(AuthProfileError):
    """A Netscape cookie jar cannot be parsed or represented safely."""


_CONTROL = re.compile(r"[\t\r\n]")
_SITE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_WINDOWS_RESERVED = {
    "con", "prn", "aux", "nul",
    *(f"com{number}" for number in range(1, 10)),
    *(f"lpt{number}" for number in range(1, 10)),
}
_BINDING_FILE = ".hermes-auth-profile.json"
_PSL = TLDExtract(
    cache_dir=None,
    suffix_list_urls=(),
    include_psl_private_domains=True,
)


def _normalize_domain(value: str) -> str:
    return value.strip().lower().lstrip(".").rstrip(".")


def _normalize_suffixes(values: Iterable[str]) -> tuple[str, ...]:
    normalized: list[str] = []
    for value in values:
        raw = _normalize_domain(value)
        if not raw or _CONTROL.search(raw):
            raise AuthProfileError("at least one valid domain suffix is required")
        try:
            suffix = raw.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise AuthProfileError("domain suffix is not valid IDNA") from exc
        labels = suffix.split(".")
        if len(labels) < 2 or any(not _DNS_LABEL.fullmatch(label) for label in labels):
            raise AuthProfileError("domain suffix is not a valid registrable domain")
        extracted = _PSL(suffix)
        if not extracted.suffix or not extracted.domain:
            raise AuthProfileError("public suffixes are not valid cookie export scopes")
        normalized.append(suffix)
    suffixes = tuple(normalized)
    if not suffixes:
        raise AuthProfileError("at least one valid domain suffix is required")
    return suffixes


def domain_matches(host: str, allowed_suffixes: Iterable[str]) -> bool:
    raw = str(host).lower()
    if raw != raw.strip() or _CONTROL.search(raw):
        return False
    if raw.startswith("."):
        raw = raw[1:]
    if raw.startswith("."):
        return False
    if raw.endswith("."):
        raw = raw[:-1]
    try:
        normalized = raw.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    labels = normalized.split(".")
    if (
        len(normalized) > 253
        or len(labels) < 2
        or any(not _DNS_LABEL.fullmatch(label) for label in labels)
    ):
        return False
    for suffix in _normalize_suffixes(allowed_suffixes):
        if normalized == suffix or normalized.endswith("." + suffix):
            return True
    return False


def _safe_field(value: Any, field: str) -> str:
    rendered = str(value)
    if _CONTROL.search(rendered):
        raise CookieFormatError(f"cookie {field} contains a forbidden control character")
    return rendered


def parse_netscape(path: Path, allowed_domains: Iterable[str]) -> list[dict[str, Any]]:
    suffixes = _normalize_suffixes(allowed_domains)
    try:
        lines = path.read_text(encoding="utf-8", errors="strict").splitlines()
    except (OSError, UnicodeError) as exc:
        raise CookieFormatError("unable to read Netscape cookie file") from exc

    cookies: list[dict[str, Any]] = []
    for line_number, raw in enumerate(lines, start=1):
        http_only = raw.startswith("#HttpOnly_")
        if http_only:
            raw = raw[len("#HttpOnly_"):]
        elif not raw or raw.startswith("#"):
            continue

        columns = raw.split("\t")
        if len(columns) != 7:
            raise CookieFormatError(f"invalid Netscape cookie structure at line {line_number}")
        domain, _, cookie_path, secure, expiry, name, value = columns
        if not domain_matches(domain, suffixes):
            continue
        domain = _safe_field(domain, "domain")
        cookie_path = _safe_field(cookie_path or "/", "path")
        name = _safe_field(name, "name")
        value = _safe_field(value, "value")
        if not name:
            raise CookieFormatError(f"empty cookie name at line {line_number}")
        try:
            expires = int(expiry)
        except ValueError as exc:
            raise CookieFormatError(f"invalid cookie expiry at line {line_number}") from exc

        cookie: dict[str, Any] = {
            "domain": domain,
            "path": cookie_path,
            "secure": secure.upper() == "TRUE",
            "httpOnly": http_only,
            "name": name,
            "value": value,
        }
        if expires > 0:
            cookie["expires"] = float(expires)
        cookies.append(cookie)
    return cookies


def filter_cookies(
    cookies: Iterable[dict[str, Any]], allowed_domains: Iterable[str]
) -> list[dict[str, Any]]:
    suffixes = _normalize_suffixes(allowed_domains)
    return [
        cookie for cookie in cookies
        if domain_matches(str(cookie.get("domain", "")), suffixes)
    ]


def require_cookie_names(
    cookies: Iterable[dict[str, Any]], required_names: Iterable[str]
) -> None:
    required = {str(name) for name in required_names if str(name)}
    present = {str(cookie.get("name", "")) for cookie in cookies}
    missing = sorted(required - present)
    if missing:
        raise AuthProfileError(f"required cookie names are missing: {missing}")


def write_netscape(
    path: Path,
    cookies: Iterable[dict[str, Any]],
    allowed_domains: Iterable[str],
) -> None:
    selected = filter_cookies(cookies, allowed_domains)
    lines = [
        "# Netscape HTTP Cookie File",
        "# Exported from a dedicated local Chrome auth profile.",
    ]
    for cookie in sorted(
        selected,
        key=lambda item: (
            str(item.get("domain", "")),
            str(item.get("path", "/")),
            str(item.get("name", "")),
        ),
    ):
        domain = _safe_field(cookie.get("domain", ""), "domain")
        cookie_path = _safe_field(cookie.get("path") or "/", "path")
        name = _safe_field(cookie.get("name", ""), "name")
        value = _safe_field(cookie.get("value", ""), "value")
        if not domain or not name:
            raise CookieFormatError("cookie domain and name must be non-empty")
        output_domain = "#HttpOnly_" + domain if cookie.get("httpOnly") else domain
        include_subdomains = "TRUE" if domain.startswith(".") else "FALSE"
        try:
            expires = max(0, int(float(cookie.get("expires") or 0)))
        except (TypeError, ValueError, OverflowError) as exc:
            raise CookieFormatError("cookie expiry is not a finite integer") from exc
        lines.append("\t".join((
            output_domain,
            include_subdomains,
            cookie_path,
            "TRUE" if cookie.get("secure") else "FALSE",
            str(expires),
            name,
            value,
        )))

    parent = path.parent
    temporary_name: str | None = None
    directory_fd: int | None = None
    installed_by_us = False
    try:
        parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        if parent.is_symlink():
            raise CookieFormatError("cookie output parent must not be a symlink")
        directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        directory_flags |= getattr(os, "O_NOFOLLOW", 0)
        directory_fd = os.open(parent, directory_flags)
        parent_stat = os.fstat(directory_fd)
        path_parent_stat = os.stat(parent, follow_symlinks=False)
        if (
            parent_stat.st_uid != os.getuid()
            or parent_stat.st_mode & 0o022
            or (parent_stat.st_dev, parent_stat.st_ino)
            != (path_parent_stat.st_dev, path_parent_stat.st_ino)
        ):
            raise CookieFormatError("cookie output parent must be private and owned")
        try:
            existing = os.stat(path.name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(existing.st_mode):
                raise CookieFormatError("cookie output must be a regular file")
        temporary_name = f".{path.name}.{secrets.token_hex(16)}.tmp"
        temporary_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        temporary_flags |= getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(temporary_name, temporary_flags, 0o600, dir_fd=directory_fd)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write("\n".join(lines) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        temporary_stat = os.stat(
            temporary_name, dir_fd=directory_fd, follow_symlinks=False)
        if not stat.S_ISREG(temporary_stat.st_mode) or temporary_stat.st_nlink != 1:
            raise CookieFormatError("secure cookie temporary file validation failed")
        os.replace(
            temporary_name,
            path.name,
            src_dir_fd=directory_fd,
            dst_dir_fd=directory_fd,
        )
        temporary_name = None
        installed_by_us = True
        installed = os.stat(path.name, dir_fd=directory_fd, follow_symlinks=False)
        if not stat.S_ISREG(installed.st_mode) or stat.S_IMODE(installed.st_mode) != 0o600:
            raise CookieFormatError("installed cookie file validation failed")
        os.fsync(directory_fd)
        current_parent = os.stat(parent, follow_symlinks=False)
        if (
            current_parent.st_dev,
            current_parent.st_ino,
        ) != (parent_stat.st_dev, parent_stat.st_ino):
            os.unlink(path.name, dir_fd=directory_fd)
            installed_by_us = False
            os.fsync(directory_fd)
            raise CookieFormatError("cookie output parent changed during write")
        installed_by_us = False
    except CookieFormatError:
        if installed_by_us and directory_fd is not None:
            try:
                os.unlink(path.name, dir_fd=directory_fd)
                os.fsync(directory_fd)
            except OSError as cleanup_error:
                raise CookieFormatError(
                    "secure cookie cleanup failed") from cleanup_error
        raise
    except OSError as exc:
        if installed_by_us and directory_fd is not None:
            try:
                os.unlink(path.name, dir_fd=directory_fd)
                os.fsync(directory_fd)
            except OSError as cleanup_error:
                raise CookieFormatError(
                    "secure cookie cleanup failed") from cleanup_error
        raise CookieFormatError("secure cookie write failed") from exc
    finally:
        if temporary_name is not None and directory_fd is not None:
            try:
                os.unlink(temporary_name, dir_fd=directory_fd)
            except OSError:
                pass
        if directory_fd is not None:
            os.close(directory_fd)


class CDPClient:
    def __init__(self, ws: Any):
        self.ws = ws
        self.counter = 0

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self.counter += 1
        command_id = self.counter
        self.ws.send(json.dumps({
            "id": command_id,
            "method": method,
            "params": params or {},
        }))
        while True:
            try:
                response = json.loads(self.ws.recv())
            except Exception as exc:
                raise AuthProfileError(f"CDP {method} did not return valid JSON") from exc
            if response.get("id") != command_id:
                continue
            if "error" in response:
                error = response.get("error") or {}
                code = error.get("code", "unknown")
                raise AuthProfileError(f"CDP {method} failed (code {code})")
            result = response.get("result", {})
            return result if isinstance(result, dict) else {}

    def close_browser(self) -> None:
        try:
            self.call("Browser.close")
        finally:
            self.ws.close()


def finalize_browser(client: Any | None, marker: Path, process: Any | None) -> None:
    pending_interrupt: BaseException | None = None
    if client is not None:
        try:
            client.close_browser()
        except BaseException as exc:
            if not isinstance(exc, Exception):
                pending_interrupt = exc
    if process is not None:
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                process.terminate()
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    process.kill()
                    process.wait(timeout=5)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    raise AuthProfileError(
                        "dedicated Chrome cleanup could not be verified") from exc
            except OSError as exc:
                raise AuthProfileError(
                    "dedicated Chrome cleanup could not be verified") from exc
        except OSError as exc:
            raise AuthProfileError(
                "dedicated Chrome cleanup could not be verified") from exc
    try:
        marker.unlink(missing_ok=True)
    except OSError as exc:
        raise AuthProfileError("CDP marker cleanup failed") from exc
    if pending_interrupt is not None:
        raise pending_interrupt


def _run_text(
    argv: Sequence[str],
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> str:
    try:
        completed = runner(
            list(argv),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise AuthProfileError("external environment operation failed") from exc
    if completed.returncode != 0 or not completed.stdout.strip():
        raise AuthProfileError("Windows environment discovery failed")
    return completed.stdout.strip()


def discover_windows_paths(
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> tuple[str, str]:
    local_app_data = _run_text([
        "powershell.exe",
        "-NoProfile",
        "-Command",
        "[Environment]::GetFolderPath('LocalApplicationData')",
    ], runner=runner)
    chrome = _run_text([
        "powershell.exe",
        "-NoProfile",
        "-Command",
        "$paths=@("
        "[IO.Path]::Combine($env:ProgramFiles,'Google','Chrome','Application','chrome.exe'),"
        "[IO.Path]::Combine(${env:ProgramFiles(x86)},'Google','Chrome','Application','chrome.exe'),"
        "[IO.Path]::Combine($env:LOCALAPPDATA,'Google','Chrome','Application','chrome.exe'));"
        "foreach($path in $paths){if([IO.File]::Exists($path)){Write-Output $path;break}}",
    ], runner=runner)
    return local_app_data, chrome


def windows_to_wsl(
    windows_path: str,
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> Path:
    if not windows_path or windows_path.startswith("-"):
        raise AuthProfileError("Windows path is not valid for translation")
    return Path(_run_text(["wslpath", "-u", windows_path], runner=runner))


def validate_site(site: str) -> str:
    if not _SITE.fullmatch(site) or site in _WINDOWS_RESERVED:
        raise AuthProfileError("site/profile name contains unsupported characters")
    return site


def ensure_profile_binding(
    profile_wsl: Path, site: str, allowed_domains: Iterable[str]
) -> None:
    canonical_site = validate_site(site)
    suffixes = sorted(_normalize_suffixes(allowed_domains))
    try:
        if profile_wsl.is_symlink():
            raise AuthProfileError("dedicated profile must not be a link")
        profile_wsl.mkdir(parents=True, exist_ok=True)
        binding = profile_wsl / _BINDING_FILE
        if binding.is_symlink():
            raise AuthProfileError("profile binding must not be a link")
        desired = {"version": 1, "site": canonical_site, "domains": suffixes}
        if binding.exists():
            try:
                actual = json.loads(binding.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                raise AuthProfileError("profile binding is invalid") from exc
            if actual != desired:
                raise AuthProfileError("profile binding does not match requested site")
            return
        fd, temporary = tempfile.mkstemp(
            prefix=binding.name + ".", suffix=".tmp", dir=profile_wsl)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(desired, handle, sort_keys=True, separators=(",", ":"))
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, binding)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    except AuthProfileError:
        raise
    except OSError as exc:
        raise AuthProfileError("dedicated profile binding operation failed") from exc


def promote_candidate(
    candidate: Path,
    target: Path,
    allowed_domains: Iterable[str],
    required_names: Iterable[str],
    *,
    login_verified: bool,
    entitlement_verified: bool,
) -> None:
    if not (login_verified and entitlement_verified):
        try:
            candidate.unlink(missing_ok=True)
        except OSError:
            pass
        raise AuthProfileError("external authentication verification is incomplete")
    try:
        candidate_stat = os.lstat(candidate)
        if (
            not stat.S_ISREG(candidate_stat.st_mode)
            or candidate_stat.st_uid != os.getuid()
            or stat.S_IMODE(candidate_stat.st_mode) != 0o600
        ):
            raise AuthProfileError("candidate cookie file is not private and regular")
        cookies = parse_netscape(candidate, allowed_domains)
        require_cookie_names(cookies, required_names)
        write_netscape(target, cookies, allowed_domains)
    except AuthProfileError:
        try:
            candidate.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    except OSError as exc:
        try:
            candidate.unlink(missing_ok=True)
        except OSError:
            pass
        raise AuthProfileError("candidate promotion failed") from exc
    try:
        candidate.unlink(missing_ok=True)
    except OSError as exc:
        raise AuthProfileError("candidate cleanup failed after promotion") from exc


def wait_for_devtools(marker: Path, timeout: float = 30.0) -> tuple[int, str]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if marker.is_file():
            try:
                lines = marker.read_text(encoding="utf-8").splitlines()
                if len(lines) >= 2:
                    return int(lines[0]), lines[1]
            except (OSError, UnicodeError, ValueError):
                pass
        time.sleep(0.2)
    raise AuthProfileError("dedicated Chrome did not expose a local CDP endpoint")


def launch_browser(
    chrome_windows: str,
    profile_windows: str,
    profile_wsl: Path,
    *,
    popen: Callable[..., Any] = subprocess.Popen,
) -> tuple[CDPClient, Path, Any]:
    try:
        profile_wsl.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise AuthProfileError("dedicated profile initialization failed") from exc
    marker = profile_wsl / "DevToolsActivePort"
    try:
        marker.unlink(missing_ok=True)
    except OSError as exc:
        raise AuthProfileError("stale CDP marker cleanup failed") from exc
    chrome_wsl = windows_to_wsl(chrome_windows)
    argv = [
        str(chrome_wsl),
        "--headless=new",
        "--remote-debugging-address=127.0.0.1",
        "--remote-debugging-port=0",
        f"--user-data-dir={profile_windows}",
        "--no-first-run",
        "--no-default-browser-check",
        "about:blank",
    ]
    try:
        process = popen(
            argv,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            shell=False,
        )
    except OSError as exc:
        raise AuthProfileError("failed to launch dedicated Chrome") from exc
    try:
        port, browser_path = wait_for_devtools(marker)
        os.environ["NO_PROXY"] = "127.0.0.1,localhost"
        os.environ["no_proxy"] = "127.0.0.1,localhost"
        try:
            ws = websocket.create_connection(
                f"ws://127.0.0.1:{port}{browser_path}",
                timeout=20,
                suppress_origin=True,
            )
        except Exception as exc:
            raise AuthProfileError(
                "failed to connect to the local CDP endpoint") from exc
        client = CDPClient(ws)
    except BaseException:
        finalize_browser(None, marker, process)
        raise
    return client, marker, process


def execute(args: argparse.Namespace) -> None:
    site = validate_site(args.site)
    suffixes = _normalize_suffixes(args.domain)
    if args.action == "promote":
        promote_candidate(
            args.candidate_file,
            args.cookie_file,
            suffixes,
            args.required_cookie,
            login_verified=args.login_verified,
            entitlement_verified=args.entitlement_verified,
        )
        print("candidate_promoted=True")
        print("action=promote")
        return
    local_app_data, discovered_chrome = discover_windows_paths()
    chrome_windows = args.chrome_path or discovered_chrome
    profile_windows = (
        local_app_data.rstrip("\\/") + f"\\Hermes\\AuthProfiles\\{site}")
    profile_wsl = windows_to_wsl(profile_windows)
    ensure_profile_binding(profile_wsl, site, suffixes)
    marker = profile_wsl / "DevToolsActivePort"
    client: CDPClient | None = None
    process: Any | None = None
    cookie_count = 0
    try:
        client, marker, process = launch_browser(
            chrome_windows, profile_windows, profile_wsl)
        if args.action == "bootstrap":
            source = parse_netscape(args.cookie_file, suffixes)
            require_cookie_names(source, args.required_cookie)
            client.call("Storage.setCookies", {"cookies": source})
        current = filter_cookies(
            client.call("Storage.getCookies").get("cookies", []), suffixes)
        require_cookie_names(current, args.required_cookie)
        if args.action == "refresh":
            write_netscape(args.candidate_file, current, suffixes)
        cookie_count = len(current)
    finally:
        finalize_browser(client, marker, process)
    if args.action == "refresh":
        print("candidate_refreshed=True")
    print(f"cookie_count={cookie_count}")
    print(f"action={args.action}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Manage a persistent, site-isolated Windows Chrome auth profile from WSL2."
    )
    subparsers = parser.add_subparsers(dest="action", required=True)
    def add_common(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--site", required=True)
        sub.add_argument("--domain", action="append", required=True)
        sub.add_argument("--required-cookie", action="append", required=True)

    bootstrap = subparsers.add_parser("bootstrap")
    add_common(bootstrap)
    bootstrap.add_argument("--cookie-file", type=Path, required=True)
    bootstrap.add_argument("--chrome-path")

    refresh = subparsers.add_parser("refresh")
    add_common(refresh)
    refresh.add_argument("--candidate-file", type=Path, required=True)
    refresh.add_argument("--chrome-path")

    promote = subparsers.add_parser("promote")
    add_common(promote)
    promote.add_argument("--candidate-file", type=Path, required=True)
    promote.add_argument("--cookie-file", type=Path, required=True)
    promote.add_argument("--login-verified", action="store_true")
    promote.add_argument("--entitlement-verified", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        execute(args)
    except AuthProfileError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except Exception:
        print("error: unexpected sanitized boundary failure", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
