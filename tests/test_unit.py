from __future__ import annotations

from importlib.metadata import PackageNotFoundError
from pathlib import Path

import pytest

import fritzbox_upload_certificate as fuc


def test_pbkdf2_response() -> None:
    # example from AVM's technical note "Session-IDs im FRITZ!Box Webinterface"
    assert fuc.pbkdf2_response("2$10000$5A1711$2000$5A1722", "1example!") == (
        "5A1722$1798a1672bca7c6463d6b245f82b53703b0f50813401b03e4045a5861e689adb"
    )


@pytest.mark.parametrize(
    "challenge",
    [
        "",
        "2$10000$5A1711$2000",  # missing salt
        "2$10000$5A1711$2000$5A1722$00",  # extra field
        "3$10000$5A1711$2000$5A1722",  # other version
        "2$x$5A1711$2000$5A1722",  # iterations not a number
        "2$\uff11\uff10\uff10\uff10\uff10$5A1711$2000$5A1722",  # full-width digits
        "2$+10000$5A1711$2000$5A1722",  # sign
        "2$10_000$5A1711$2000$5A1722",  # underscore
        "2$10000$$2000$5A1722",  # empty salt
        "2$10000$5A1711$2000$5A 1722",  # space in salt
        "2$10000$5A1711$2000$5A172",  # odd number of hex digits
        "2$10000$5A1711$2000$5A1722\n",  # trailing newline
    ],
)
def test_pbkdf2_response_invalid_challenge(challenge: str) -> None:
    with pytest.raises(fuc.FritzBoxError, match="Invalid challenge"):
        fuc.pbkdf2_response(challenge, "password")


@pytest.mark.parametrize(
    ("iter1", "iter2"), [(0, 2000), (999, 2000), (10000, 999), (1_000_001, 2000)]
)
def test_pbkdf2_response_implausible_iterations(iter1: int, iter2: int) -> None:
    with pytest.raises(fuc.FritzBoxError, match="Implausible number of iterations"):
        fuc.pbkdf2_response(f"2${iter1}$5A1711${iter2}$5A1722", "password")


def test_pbkdf2_response_iteration_limits() -> None:
    fuc.pbkdf2_response("2$1000$5a1711$1000000$5a1722", "password")


@pytest.mark.parametrize(
    ("baseurl", "expected"),
    [
        ("fritz.box", "https://fritz.box"),
        ("fritz.box/", "https://fritz.box"),
        ("https://fritz.box:8443/", "https://fritz.box:8443"),
        ("http://fritz.box", "http://fritz.box"),
    ],
)
def test_normalize_baseurl(baseurl: str, expected: str) -> None:
    assert fuc.normalize_baseurl(baseurl) == expected


def test_read_bundle_drops_empty_lines(tmp_path: Path) -> None:
    fullchain = tmp_path / "fullchain.pem"
    privkey = tmp_path / "privkey.pem"
    fullchain.write_text("CERT 1\n\nCERT 2\n  \n")
    privkey.write_text("\nKEY\n")
    assert fuc.read_bundle(fullchain, privkey) == "CERT 1\nCERT 2\nKEY\n"


ARGS = ["-b", "fritz.box", "-u", "admin", "-p", "secret", "-f", "f.pem", "-k", "k.pem"]


def test_parse_args() -> None:
    args = fuc.parse_args(ARGS)
    assert args.baseurl == "fritz.box"
    assert args.fullchain == Path("f.pem")
    assert args.privkey == Path("k.pem")
    assert not args.debug
    assert not args.accept_default_certificate


def test_parse_args_long_options() -> None:
    args = fuc.parse_args(
        [
            "--baseurl=fritz.box",
            "--username=admin",
            "--password=secret",
            "--fullchain=f.pem",
            "--privkey=k.pem",
            "--debug",
            "--accept-default-certificate",
        ]
    )
    assert args.debug
    assert args.accept_default_certificate


def test_parse_args_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in [
        ("BASEURL", "fritz.box"),
        ("USERNAME", "admin"),
        ("PASSWORD", "secret"),
        ("FULLCHAIN", "f.pem"),
        ("PRIVKEY", "k.pem"),
        ("DEBUG", "1"),
    ]:
        monkeypatch.setenv(f"FRITZBOX_{name}", value)
    args = fuc.parse_args([])
    assert args.password == "secret"
    assert args.fullchain == Path("f.pem")
    assert args.privkey == Path("k.pem")
    assert args.debug


def test_parse_args_missing(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        fuc.parse_args(["-b", "fritz.box", "-f", "f.pem"])
    assert exc.value.code == 2
    assert "missing required settings: username, password, privkey" in (
        capsys.readouterr().err
    )


def test_parse_args_https_only(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        fuc.parse_args(["-b", "http://fritz.box", *ARGS[2:]])
    assert exc.value.code == 2
    assert "baseurl must use https" in capsys.readouterr().err


@pytest.mark.parametrize("option", ["-V", "--version"])
def test_version(option: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        fuc.parse_args([option])
    assert exc.value.code == 0
    assert capsys.readouterr().out.endswith(f" {fuc.get_version()}\n")


def test_version_not_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    def not_found(name: str) -> str:
        raise PackageNotFoundError(name)

    monkeypatch.setattr(fuc, "version", not_found)
    assert fuc.get_version() == "unknown"


def test_upload_requires_login() -> None:
    with pytest.raises(fuc.FritzBoxError, match="Not logged in"):
        fuc.FritzBox("fritz.box").upload_certificate("")


def test_upload_requires_certificate() -> None:
    box = fuc.FritzBox("fritz.box")
    box.sid = "0123456789abcdef"
    with pytest.raises(fuc.FritzBoxError, match="No certificate found"):
        box.upload_certificate("-----BEGIN PRIVATE KEY-----\n")
