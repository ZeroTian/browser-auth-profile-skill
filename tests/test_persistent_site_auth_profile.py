from __future__ import annotations

import importlib.util
import os
import stat
from pathlib import Path

import pytest


MODULE_PATH = Path(__file__).parents[1] / "scripts" / "persistent_site_auth_profile.py"
SPEC = importlib.util.spec_from_file_location("persistent_site_auth_profile", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class FakeWebSocket:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.sent = []
        self.closed = False

    def send(self, payload):
        self.sent.append(payload)

    def recv(self):
        return next(self.responses)

    def close(self):
        self.closed = True


class RecordingRunner:
    def __init__(self, outputs):
        self.outputs = iter(outputs)
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        return MODULE.subprocess.CompletedProcess(argv, 0, next(self.outputs), "")


def test_domain_matching_uses_dns_label_boundary():
    assert MODULE.domain_matches("bilibili.com", ["bilibili.com"])
    assert MODULE.domain_matches(".api.bilibili.com", ["bilibili.com"])
    assert MODULE.domain_matches("API.BILIBILI.COM.", ["bilibili.com"])
    assert not MODULE.domain_matches("evilbilibili.com", ["bilibili.com"])
    assert not MODULE.domain_matches("bilibili.com.evil.example", ["bilibili.com"])
    assert not MODULE.domain_matches("bad..bilibili.com", ["bilibili.com"])
    assert not MODULE.domain_matches("bad_.bilibili.com", ["bilibili.com"])
    assert not MODULE.domain_matches("x:443.bilibili.com", ["bilibili.com"])


@pytest.mark.parametrize(
    "suffix", ["com", "co.uk", "5g.in", "localhost", "bad..com", "-bad.com"])
def test_public_or_malformed_suffixes_are_rejected(suffix):
    with pytest.raises(MODULE.AuthProfileError):
        MODULE.domain_matches("example.com", [suffix])


def test_http_only_round_trip_and_session_expiry_normalization(tmp_path):
    source = tmp_path / "source.txt"
    source.write_text(
        "# Netscape HTTP Cookie File\n"
        "#HttpOnly_.example.com\tTRUE\t/\tTRUE\t-1\tSESSION_ID\tfixture-value\n"
        ".outside.org\tTRUE\t/\tFALSE\t0\tOUTSIDE\tignored-value\n",
        encoding="utf-8",
    )

    cookies = MODULE.parse_netscape(source, ["example.com"])

    assert len(cookies) == 1
    assert cookies[0]["httpOnly"] is True
    assert "expires" not in cookies[0]

    output = tmp_path / "output.txt"
    MODULE.write_netscape(output, cookies, ["example.com"])
    rendered = output.read_text(encoding="utf-8")
    assert "#HttpOnly_.example.com\tTRUE\t/\tTRUE\t0\tSESSION_ID" in rendered
    assert "outside.org" not in rendered


def test_parse_rejects_structurally_malformed_cookie_lines(tmp_path):
    source = tmp_path / "bad.txt"
    source.write_text(
        ".example.com\tTRUE\t/\tFALSE\t0\tBROKEN\n",
        encoding="utf-8",
    )

    with pytest.raises(MODULE.CookieFormatError, match="line 1"):
        MODULE.parse_netscape(source, ["example.com"])


def test_write_rejects_tab_or_newline_fields_without_exposing_values(tmp_path):
    cookie = {
        "domain": ".example.com",
        "path": "/",
        "secure": True,
        "httpOnly": True,
        "name": "SESSION_ID",
        "value": "SENSITIVE_SENTINEL\npayload",
    }

    with pytest.raises(MODULE.CookieFormatError) as caught:
        MODULE.write_netscape(tmp_path / "jar.txt", [cookie], ["example.com"])

    assert "SENSITIVE_SENTINEL" not in str(caught.value)
    assert "payload" not in str(caught.value)


def test_required_cookie_failure_lists_names_not_values():
    cookies = [{"name": "OTHER", "value": "fixture-value"}]

    with pytest.raises(MODULE.AuthProfileError) as caught:
        MODULE.require_cookie_names(cookies, ["SESSION_ID", "CSRF_TOKEN"])

    message = str(caught.value)
    assert "SESSION_ID" in message
    assert "CSRF_TOKEN" in message
    assert "fixture-value" not in message


def test_atomic_output_has_private_mode_and_no_temp_residue(tmp_path):
    output = tmp_path / "jar.txt"
    cookies = [{
        "domain": ".example.com",
        "path": "/",
        "secure": True,
        "httpOnly": True,
        "name": "SESSION_ID",
        "value": "fixture-value",
    }]

    MODULE.write_netscape(output, cookies, ["example.com"])

    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert list(tmp_path.glob("jar.txt.*.tmp")) == []


def test_atomic_output_rejects_symlink_destination(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("do-not-change", encoding="utf-8")
    output = tmp_path / "jar.txt"
    output.symlink_to(victim)
    cookies = [{
        "domain": ".example.com", "path": "/", "secure": True,
        "httpOnly": True, "name": "SESSION_ID", "value": "fixture-value",
    }]

    with pytest.raises(MODULE.CookieFormatError):
        MODULE.write_netscape(output, cookies, ["example.com"])

    assert victim.read_text(encoding="utf-8") == "do-not-change"


def test_atomic_output_rejects_world_writable_parent(tmp_path):
    unsafe = tmp_path / "unsafe"
    unsafe.mkdir(mode=0o777)
    unsafe.chmod(0o777)
    cookies = [{
        "domain": ".example.com", "path": "/", "secure": True,
        "httpOnly": True, "name": "SESSION_ID", "value": "fixture-value",
    }]

    with pytest.raises(MODULE.CookieFormatError):
        MODULE.write_netscape(unsafe / "jar.txt", cookies, ["example.com"])


def test_atomic_replace_is_descriptor_relative(monkeypatch, tmp_path):
    calls = []
    real_replace = MODULE.os.replace

    def recording_replace(source, target, **kwargs):
        calls.append(kwargs)
        return real_replace(source, target, **kwargs)

    monkeypatch.setattr(MODULE.os, "replace", recording_replace)
    cookies = [{
        "domain": ".example.com", "path": "/", "secure": True,
        "httpOnly": True, "name": "SESSION_ID", "value": "fixture-value",
    }]
    MODULE.write_netscape(tmp_path / "jar.txt", cookies, ["example.com"])

    assert calls
    assert calls[-1]["src_dir_fd"] == calls[-1]["dst_dir_fd"]


def test_atomic_writer_removes_installed_file_if_parent_recheck_fails(monkeypatch, tmp_path):
    real_stat = MODULE.os.stat
    parent_checks = 0

    def failing_recheck(path, *args, **kwargs):
        nonlocal parent_checks
        if path == tmp_path and kwargs.get("follow_symlinks") is False:
            parent_checks += 1
            if parent_checks == 2:
                raise FileNotFoundError("simulated parent rename")
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(MODULE.os, "stat", failing_recheck)
    output = tmp_path / "jar.txt"
    cookies = [{
        "domain": ".example.com", "path": "/", "secure": True,
        "httpOnly": True, "name": "SESSION_ID", "value": "fixture-value",
    }]

    with pytest.raises(MODULE.CookieFormatError):
        MODULE.write_netscape(output, cookies, ["example.com"])
    assert not output.exists()


def test_cdp_error_does_not_echo_response_payload_or_cookie_value():
    ws = FakeWebSocket([
        '{"id": 1, "error": {"code": -32000, "message": "failed fixture-secret"}}'
    ])
    client = MODULE.CDPClient(ws)

    with pytest.raises(MODULE.AuthProfileError) as caught:
        client.call("Storage.getCookies")

    message = str(caught.value)
    assert "Storage.getCookies" in message
    assert "-32000" in message
    assert "fixture-secret" not in message


def test_windows_discovery_uses_list_argv_and_never_shell():
    runner = RecordingRunner([
        "C:\\Users\\Example\\AppData\\Local\n",
        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\n",
    ])

    local_app_data, chrome = MODULE.discover_windows_paths(runner=runner)

    assert local_app_data.endswith("AppData\\Local")
    assert chrome.endswith("chrome.exe")
    assert len(runner.calls) == 2
    for argv, kwargs in runner.calls:
        assert isinstance(argv, list)
        assert argv[0] == "powershell.exe"
        assert kwargs.get("shell", False) is False
    chrome_command = runner.calls[1][0][-1]
    assert "[IO.Path]::Combine" in chrome_command
    assert "[IO.File]::Exists" in chrome_command


def test_finalize_terminates_process_and_removes_marker_after_close_failure(tmp_path):
    marker = tmp_path / "DevToolsActivePort"
    marker.write_text("1234\n/devtools/browser/id\n", encoding="utf-8")

    class FailingClient:
        def close_browser(self):
            raise RuntimeError("close failed")

    class Process:
        def __init__(self):
            self.terminated = False

        def wait(self, timeout):
            if not self.terminated:
                raise MODULE.subprocess.TimeoutExpired("chrome", timeout)
            return 0

        def terminate(self):
            self.terminated = True

        def kill(self):
            raise AssertionError("kill should not be needed")

    process = Process()
    MODULE.finalize_browser(FailingClient(), marker, process)
    assert process.terminated
    assert not marker.exists()


def test_finalize_reports_unverified_cleanup_and_preserves_marker(tmp_path):
    marker = tmp_path / "DevToolsActivePort"
    marker.write_text("1234\n/devtools/browser/id\n", encoding="utf-8")

    class Process:
        def wait(self, timeout):
            raise MODULE.subprocess.TimeoutExpired("chrome", timeout)

        def terminate(self):
            pass

        def kill(self):
            pass

    with pytest.raises(MODULE.AuthProfileError, match="cleanup"):
        MODULE.finalize_browser(None, marker, Process())
    assert marker.exists()


def test_finalize_propagates_keyboard_interrupt_only_after_process_cleanup(tmp_path):
    marker = tmp_path / "DevToolsActivePort"
    marker.write_text("1234\n/devtools/browser/id\n", encoding="utf-8")

    class Client:
        def close_browser(self):
            raise KeyboardInterrupt()

    class Process:
        def __init__(self):
            self.terminated = False

        def wait(self, timeout):
            if not self.terminated:
                raise MODULE.subprocess.TimeoutExpired("chrome", timeout)
            return 0

        def terminate(self):
            self.terminated = True

        def kill(self):
            raise AssertionError("kill should not be needed")

    process = Process()
    with pytest.raises(KeyboardInterrupt):
        MODULE.finalize_browser(Client(), marker, process)
    assert process.terminated
    assert not marker.exists()


def test_launch_timeout_terminates_spawned_chrome(monkeypatch, tmp_path):
    class Process:
        def __init__(self):
            self.terminated = False

        def wait(self, timeout):
            if not self.terminated:
                raise MODULE.subprocess.TimeoutExpired("chrome", timeout)
            return 0

        def terminate(self):
            self.terminated = True

        def kill(self):
            raise AssertionError("kill should not be needed")

    process = Process()
    monkeypatch.setattr(MODULE, "windows_to_wsl", lambda _path: tmp_path / "chrome.exe")
    monkeypatch.setattr(
        MODULE,
        "wait_for_devtools",
        lambda _marker: (_ for _ in ()).throw(MODULE.AuthProfileError("timeout")),
    )

    with pytest.raises(MODULE.AuthProfileError, match="timeout"):
        MODULE.launch_browser(
            "C:\\Chrome.exe", "C:\\Profile", tmp_path / "profile",
            popen=lambda *_args, **_kwargs: process,
        )

    assert process.terminated
    assert not (tmp_path / "profile" / "DevToolsActivePort").exists()


def test_launch_keyboard_interrupt_terminates_spawned_chrome(monkeypatch, tmp_path):
    class Process:
        def __init__(self):
            self.terminated = False

        def wait(self, timeout):
            if not self.terminated:
                raise MODULE.subprocess.TimeoutExpired("chrome", timeout)
            return 0

        def terminate(self):
            self.terminated = True

        def kill(self):
            raise AssertionError("kill should not be needed")

    process = Process()
    monkeypatch.setattr(MODULE, "windows_to_wsl", lambda _path: tmp_path / "chrome.exe")
    monkeypatch.setattr(
        MODULE,
        "wait_for_devtools",
        lambda _marker: (_ for _ in ()).throw(KeyboardInterrupt()),
    )

    with pytest.raises(KeyboardInterrupt):
        MODULE.launch_browser(
            "C:\\Chrome.exe", "C:\\Profile", tmp_path / "profile",
            popen=lambda *_args, **_kwargs: process,
        )

    assert process.terminated
    assert not (tmp_path / "profile" / "DevToolsActivePort").exists()


def test_client_construction_interrupt_terminates_spawned_chrome(monkeypatch, tmp_path):
    class Process:
        def __init__(self):
            self.terminated = False

        def wait(self, timeout):
            if not self.terminated:
                raise MODULE.subprocess.TimeoutExpired("chrome", timeout)
            return 0

        def terminate(self):
            self.terminated = True

        def kill(self):
            raise AssertionError("kill should not be needed")

    process = Process()
    monkeypatch.setattr(MODULE, "windows_to_wsl", lambda _path: tmp_path / "chrome.exe")
    monkeypatch.setattr(MODULE, "wait_for_devtools", lambda _marker: (1234, "/browser/id"))
    monkeypatch.setattr(MODULE.websocket, "create_connection", lambda *_args, **_kwargs: object())
    monkeypatch.setattr(
        MODULE, "CDPClient", lambda _ws: (_ for _ in ()).throw(KeyboardInterrupt()))

    with pytest.raises(KeyboardInterrupt):
        MODULE.launch_browser(
            "C:\\Chrome.exe", "C:\\Profile", tmp_path / "profile",
            popen=lambda *_args, **_kwargs: process,
        )

    assert process.terminated
    assert not (tmp_path / "profile" / "DevToolsActivePort").exists()


@pytest.mark.parametrize("site", ["Bilibili", "con", "COM1", "name.", "name_with_account"])
def test_profile_names_are_canonical_and_windows_safe(site):
    with pytest.raises(MODULE.AuthProfileError):
        MODULE.validate_site(site)


def test_profile_binding_prevents_cross_site_reuse(tmp_path):
    profile = tmp_path / "bilibili"
    profile.mkdir()
    MODULE.ensure_profile_binding(profile, "bilibili", ["bilibili.com"])
    MODULE.ensure_profile_binding(profile, "bilibili", ["bilibili.com"])

    with pytest.raises(MODULE.AuthProfileError, match="binding"):
        MODULE.ensure_profile_binding(profile, "other", ["example.com"])


def test_profile_binding_rejects_symlink_profile(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    linked = tmp_path / "linked"
    linked.symlink_to(real, target_is_directory=True)
    with pytest.raises(MODULE.AuthProfileError):
        MODULE.ensure_profile_binding(linked, "linked", ["example.com"])


def test_promote_candidate_requires_both_external_gates_and_preserves_old_jar(tmp_path):
    candidate = tmp_path / "candidate.txt"
    candidate.write_text(
        "# Netscape HTTP Cookie File\n"
        ".example.com\tTRUE\t/\tTRUE\t0\tSESSION_ID\tnew-fixture\n",
        encoding="utf-8",
    )
    candidate.chmod(0o600)
    target = tmp_path / "production.txt"
    target.write_text("old-production", encoding="utf-8")

    with pytest.raises(MODULE.AuthProfileError, match="verification"):
        MODULE.promote_candidate(
            candidate, target, ["example.com"], ["SESSION_ID"],
            login_verified=True, entitlement_verified=False,
        )
    assert target.read_text(encoding="utf-8") == "old-production"
    assert not candidate.exists()

    candidate.write_text(
        "# Netscape HTTP Cookie File\n"
        ".example.com\tTRUE\t/\tTRUE\t0\tSESSION_ID\tnew-fixture\n",
        encoding="utf-8",
    )
    candidate.chmod(0o600)

    MODULE.promote_candidate(
        candidate, target, ["example.com"], ["SESSION_ID"],
        login_verified=True, entitlement_verified=True,
    )
    assert "new-fixture" in target.read_text(encoding="utf-8")
    assert not candidate.exists()


def test_cli_requires_at_least_one_required_cookie():
    parser = MODULE.build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args([
            "refresh", "--site", "bilibili", "--domain", "bilibili.com",
            "--candidate-file", "/tmp/candidate.txt",
        ])


def test_main_sanitizes_unexpected_boundary_errors(monkeypatch, capsys):
    def fail(_args):
        raise OSError("sensitive/path/profile")

    monkeypatch.setattr(MODULE, "execute", fail)
    result = MODULE.main([
        "refresh", "--site", "bilibili", "--domain", "bilibili.com",
        "--required-cookie", "SESSION_ID", "--candidate-file", "/tmp/candidate.txt",
    ])
    captured = capsys.readouterr()
    assert result == 1
    assert "sensitive" not in captured.err
    assert "profile" not in captured.err


def test_public_source_has_no_machine_specific_username_or_secret_literals():
    source = MODULE_PATH.read_text(encoding="utf-8")
    lowered = source.lower()
    assert "administrator" not in lowered
    assert "remote-allow-origins" not in lowered
    assert "shell=true" not in lowered.replace(" ", "")
    assert ("gh" + "p_") not in lowered
    assert ("sessdata" + "=") not in lowered
