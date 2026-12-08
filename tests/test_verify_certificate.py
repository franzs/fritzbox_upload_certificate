"""Local checks of certificate and private key before connecting."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import PKI, issue

import fritzbox_upload_certificate as fuc


def test_valid(pki: PKI) -> None:
    fuc.verify_certificate(pki.fullchain, pki.privkey, "localhost")


def test_valid_ip_address(pki: PKI) -> None:
    fuc.verify_certificate(pki.fullchain, pki.privkey, "127.0.0.1")


def test_ca_from_curl_ca_bundle(monkeypatch: pytest.MonkeyPatch, pki: PKI) -> None:
    monkeypatch.delenv("REQUESTS_CA_BUNDLE")
    monkeypatch.setenv("CURL_CA_BUNDLE", str(pki.ca))
    fuc.verify_certificate(pki.fullchain, pki.privkey, "localhost")


def test_untrusted_ca(monkeypatch: pytest.MonkeyPatch, pki: PKI) -> None:
    monkeypatch.delenv("REQUESTS_CA_BUNDLE")  # default CAs of requests
    with pytest.raises(fuc.FritzBoxError, match="Invalid certificate: unable to get"):
        fuc.verify_certificate(pki.fullchain, pki.privkey, "localhost")


def test_missing_intermediate(pki: PKI, tmp_path: Path) -> None:
    fullchain = pki.write(tmp_path / "leaf.pem", pki.leaf.cert_pem)
    with pytest.raises(fuc.FritzBoxError, match="Invalid certificate: unable to get"):
        fuc.verify_certificate(fullchain, pki.privkey, "localhost")


def test_wrong_hostname(pki: PKI) -> None:
    with pytest.raises(fuc.FritzBoxError, match="Invalid certificate: Hostname"):
        fuc.verify_certificate(pki.fullchain, pki.privkey, "fritz.box")


def test_expired(pki: PKI, tmp_path: Path) -> None:
    expired = issue("localhost", pki.intermediate, san=("localhost",), days=(-30, -1))
    fullchain = pki.write(
        tmp_path / "fullchain.pem", expired.cert_pem, pki.intermediate.cert_pem
    )
    privkey = pki.write(tmp_path / "privkey.pem", expired.key_pem())
    with pytest.raises(fuc.FritzBoxError, match=r"Invalid certificate: .*expired"):
        fuc.verify_certificate(fullchain, privkey, "localhost")


def test_key_mismatch(pki: PKI, tmp_path: Path) -> None:
    privkey = pki.write(tmp_path / "privkey.pem", pki.current.key_pem())
    with pytest.raises(fuc.FritzBoxError, match="does not match the certificate"):
        fuc.verify_certificate(pki.fullchain, privkey, "localhost")


def test_invalid_key(pki: PKI, tmp_path: Path) -> None:
    privkey = pki.write(tmp_path / "privkey.pem", b"no key\n")
    with pytest.raises(fuc.FritzBoxError, match="Invalid private key"):
        fuc.verify_certificate(pki.fullchain, privkey, "localhost")


def test_encrypted_key(pki: PKI, tmp_path: Path) -> None:
    privkey = pki.write(tmp_path / "privkey.pem", pki.leaf.key_pem(b"secret"))
    with pytest.raises(fuc.FritzBoxError, match="Encrypted private keys"):
        fuc.verify_certificate(pki.fullchain, privkey, "localhost")


def test_no_certificate(pki: PKI) -> None:
    with pytest.raises(fuc.FritzBoxError, match="No valid certificate found"):
        fuc.verify_certificate(pki.privkey, pki.privkey, "localhost")
