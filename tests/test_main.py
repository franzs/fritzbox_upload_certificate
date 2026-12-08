"""End-to-end tests of the command against a fake FRITZ!Box."""

from __future__ import annotations

import dataclasses
import logging
import tempfile
import time
from pathlib import Path

import pytest
from conftest import PASSWORD, PKI, USERNAME, FakeBox

import fritzbox_upload_certificate as fuc


def run(box: FakeBox, pki: PKI, *options: str) -> int | str | None:
    """Run the command and return its exit code or error message."""
    argv = ["-b", box.url, "-u", USERNAME, "-p", PASSWORD]
    argv += ["-f", str(pki.fullchain), "-k", str(pki.privkey), *options]
    try:
        return fuc.main(argv)
    except SystemExit as e:
        return e.code


@pytest.fixture
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    """Skip the waiting for the FRITZ!Box to present a new certificate."""
    monkeypatch.setattr(time, "sleep", lambda seconds: None)


def test_upload(box: FakeBox, pki: PKI) -> None:
    assert run(box, pki) == 0
    assert box.uploads == [fuc.read_bundle(pki.fullchain, pki.privkey)]
    assert (box.logins, box.logouts) == (1, 1)


def test_wrong_password(box: FakeBox, pki: PKI) -> None:
    argv = ["-b", box.url, "-u", USERNAME, "-p", "wrong"]
    argv += ["-f", str(pki.fullchain), "-k", str(pki.privkey)]
    with pytest.raises(SystemExit, match="Login failed"):
        fuc.main(argv)
    assert box.uploads == []


def test_no_pbkdf2(box: FakeBox, pki: PKI) -> None:
    box.pbkdf2 = False
    assert "FRITZ!OS >= 7.24 is required" in str(run(box, pki))
    assert box.uploads == []


def test_import_rejected(box: FakeBox, pki: PKI, no_sleep: None) -> None:
    box.accept_import = False
    assert "Could not import certificate" in str(run(box, pki))
    assert len(box.uploads) == 1
    assert box.logouts == 1


def test_invalid_certificate_is_not_uploaded(
    box: FakeBox, pki: PKI, tmp_path: Path
) -> None:
    privkey = pki.write(tmp_path / "privkey.pem", pki.current.key_pem())
    pki = dataclasses.replace(pki, privkey=privkey)
    assert "does not match the certificate" in str(run(box, pki))
    assert box.logins == 0


def test_unreadable_files(box: FakeBox, pki: PKI, tmp_path: Path) -> None:
    pki = dataclasses.replace(pki, privkey=tmp_path / "missing.pem")
    assert "Cannot read certificate files" in str(run(box, pki))


def test_connection_refused(box: FakeBox, pki: PKI) -> None:
    box.stop()
    assert "Communication with FRITZ!Box failed" in str(run(box, pki))


def test_default_certificate_hint(box: FakeBox, pki: PKI) -> None:
    box.present(pki.default)
    result = str(run(box, pki))
    assert "Communication with FRITZ!Box failed" in result
    assert "use --accept-default-certificate" in result
    assert box.uploads == []


def test_accept_default_certificate(box: FakeBox, pki: PKI) -> None:
    box.present(pki.default)
    assert run(box, pki, "--accept-default-certificate") == 0
    assert len(box.uploads) == 1


def test_accept_default_certificate_refuses_regular(box: FakeBox, pki: PKI) -> None:
    assert "does not present its default certificate" in str(
        run(box, pki, "--accept-default-certificate")
    )
    assert box.logins == 0


def test_debug_log_omits_private_key(
    box: FakeBox,
    pki: PKI,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # let logging.basicConfig() of the command configure the root logger
    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", [])
    monkeypatch.setattr(root, "level", root.level)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    assert run(box, pki, "--debug") == 0
    for handler in root.handlers:
        handler.close()

    (debug_log,) = tmp_path.glob("fritzbox_debug.*.log")
    assert str(debug_log) in capsys.readouterr().out
    log = debug_log.read_text()
    assert "POST" in log
    assert "/cgi-bin/firmwarecfg" in log
    assert "PRIVATE KEY" not in log
    assert PASSWORD not in log
