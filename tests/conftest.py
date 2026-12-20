"""Test PKI and a fake FRITZ!Box serving HTTPS on localhost."""

from __future__ import annotations

import datetime as dt
import email.parser
import email.policy
import hashlib
import http.server
import ipaddress
import socket
import ssl
import threading
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

USERNAME = "admin"
PASSWORD = "sécret"  # non-ASCII on purpose
SID = "0123456789abcdef"
INVALID_SID = "0" * 16


@dataclass
class Identity:
    cert: x509.Certificate
    key: ec.EllipticCurvePrivateKey

    @property
    def cert_pem(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.PEM)

    def key_pem(self, password: bytes | None = None) -> bytes:
        encryption: serialization.KeySerializationEncryption = (
            serialization.BestAvailableEncryption(password)
            if password
            else serialization.NoEncryption()
        )
        return self.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
        )


def issue(
    name: str,
    issuer: Identity | None = None,
    *,
    ca: bool = False,
    san: tuple[str, ...] = (),
    days: tuple[int, int] = (-1, 30),
) -> Identity:
    """Create a certificate, self-signed if no issuer is given."""
    key = ec.generate_private_key(ec.SECP256R1())
    signer = issuer.key if issuer else key
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.cert.subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + dt.timedelta(days=days[0]))
        .not_valid_after(now + dt.timedelta(days=days[1]))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    if not ca:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([_general_name(n) for n in san]),
            critical=False,
        )
    return Identity(builder.sign(signer, hashes.SHA256()), key)


def _general_name(name: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        return x509.DNSName(name)


@dataclass(frozen=True)
class PKI:
    """Certificates for the tests, written to files where needed."""

    root: Identity
    intermediate: Identity
    leaf: Identity  # the certificate to upload, valid for localhost
    current: Identity  # the certificate the FRITZ!Box presents before the upload
    default: Identity  # the self-signed default certificate of a FRITZ!Box
    ca: Path  # file with the root certificate
    fullchain: Path
    privkey: Path

    def write(self, path: Path, *parts: bytes) -> Path:
        path.write_bytes(b"".join(parts))
        return path


@pytest.fixture(scope="session")
def pki(tmp_path_factory: pytest.TempPathFactory) -> PKI:
    tmp = tmp_path_factory.mktemp("pki")
    root = issue("Test Root CA", ca=True, days=(-1, 365))
    intermediate = issue("Test Intermediate CA", root, ca=True, days=(-1, 365))
    leaf = issue("localhost", intermediate, san=("localhost", "127.0.0.1"))
    current = issue("localhost", intermediate, san=("localhost", "127.0.0.1"))
    default = issue("192.168.178.1", san=("fritz.box", "localhost", "127.0.0.1"))

    (tmp / "ca.pem").write_bytes(root.cert_pem)
    (tmp / "fullchain.pem").write_bytes(leaf.cert_pem + intermediate.cert_pem)
    (tmp / "privkey.pem").write_bytes(leaf.key_pem())
    return PKI(
        root,
        intermediate,
        leaf,
        current,
        default,
        tmp / "ca.pem",
        tmp / "fullchain.pem",
        tmp / "privkey.pem",
    )


@pytest.fixture(autouse=True)
def environment(monkeypatch: pytest.MonkeyPatch, pki: PKI) -> None:
    """Isolate the tests from the environment and trust the test root CA."""
    for name in (
        "FRITZBOX_BASEURL",
        "FRITZBOX_USERNAME",
        "FRITZBOX_PASSWORD",
        "FRITZBOX_FULLCHAIN",
        "FRITZBOX_PRIVKEY",
        "FRITZBOX_DEBUG",
        "CURL_CA_BUNDLE",
    ):
        monkeypatch.delenv(name, raising=False)
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(pki.ca))


class FakeBox:
    """Emulates login_sid.lua and the certificate import of a FRITZ!Box."""

    def __init__(self, tmp_path: Path, identity: Identity, *chain: Identity) -> None:
        self.tmp_path = tmp_path
        self.pbkdf2 = True  # False emulates FRITZ!OS < 7.24
        self.accept_import = True  # False emulates a rejected certificate
        self.logins = 0
        self.logouts = 0
        self.uploads: list[str] = []
        self.present(identity, *chain)

        self._server = _Server(("127.0.0.1", 0), _Handler)
        self._server.box = self
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.05}
        )
        self._thread.start()

    @property
    def url(self) -> str:
        return f"https://localhost:{self._server.server_address[1]}"

    @property
    def challenge(self) -> str:
        return (
            "2$60000$c53a81f46844db185bd0d96400cd884c$6000$3bfcb933b3ea20f67b3300d350ddfaff"
            if self.pbkdf2
            else "1234567z"
        )

    def present(self, identity: Identity, *chain: Identity) -> None:
        """Present the given certificate and chain on new connections."""
        bundle = self.tmp_path / "presented.pem"
        bundle.write_bytes(
            identity.cert_pem + b"".join(c.cert_pem for c in chain) + identity.key_pem()
        )
        self.present_bundle(bundle)

    def present_bundle(self, bundle: Path) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(bundle)
        self.context = context

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join()

    def login_sid(self, form: dict[str, str]) -> str:
        sid = INVALID_SID
        if form.get("logout") == "1" and form.get("sid") == SID:
            self.logouts += 1
        elif (
            self.pbkdf2
            and form.get("username") == USERNAME
            and form.get("response") == self._expected_response()
        ):
            self.logins += 1
            sid = SID
        return (
            '<?xml version="1.0" encoding="utf-8"?><SessionInfo>'
            f"<SID>{sid}</SID><Challenge>{self.challenge}</Challenge>"
            "<BlockTime>0</BlockTime><Rights></Rights></SessionInfo>"
        )

    def _expected_response(self) -> str:
        _, iter1, salt1, iter2, salt2 = self.challenge.split("$")
        hash1 = hashlib.pbkdf2_hmac(
            "sha256", PASSWORD.encode(), bytes.fromhex(salt1), int(iter1)
        )
        hash2 = hashlib.pbkdf2_hmac("sha256", hash1, bytes.fromhex(salt2), int(iter2))
        return f"{salt2}${hash2.hex()}"

    def import_certificate(self, content_type: str, body: bytes) -> None:
        message = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(
            f"Content-Type: {content_type}\r\n\r\n".encode() + body
        )
        fields = {
            part.get_param("name", header="content-disposition"): part.get_content()
            for part in message.iter_parts()
        }
        if fields.get("sid") != SID:
            return
        bundle = fields["BoxCertImportFile"]
        bundle = bundle.decode() if isinstance(bundle, bytes) else bundle
        self.uploads.append(bundle)
        if self.accept_import:
            path = self.tmp_path / "imported.pem"
            path.write_text(bundle)
            self.present_bundle(path)


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    box: FakeBox

    def get_request(self) -> tuple[socket.socket, object]:
        sock, address = self.socket.accept()
        # the handshake happens on first read, in the request thread
        tls = self.box.context.wrap_socket(
            sock, server_side=True, do_handshake_on_connect=False
        )
        return tls, address

    def handle_error(self, request: object, client_address: object) -> None:
        pass  # e.g. clients rejecting the certificate


class _Handler(http.server.BaseHTTPRequestHandler):
    server: _Server

    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        if urllib.parse.urlsplit(self.path).path == "/login_sid.lua":
            self._send("text/xml", self.server.box.login_sid({}))
        else:
            self.send_error(404)

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        path = urllib.parse.urlsplit(self.path).path
        if path == "/login_sid.lua":
            form = dict(urllib.parse.parse_qsl(body.decode()))
            self._send("text/xml", self.server.box.login_sid(form))
        elif path == "/cgi-bin/firmwarecfg":
            self.server.box.import_certificate(self.headers["Content-Type"], body)
            self._send("text/html", "<html><body>done</body></html>")
        else:
            self.send_error(404)

    def _send(self, content_type: str, text: str) -> None:
        data = text.encode()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def box(tmp_path: Path, pki: PKI) -> Iterator[FakeBox]:
    """A FRITZ!Box presenting a regular certificate, trusted via the test CA."""
    fake = FakeBox(tmp_path, pki.current, pki.intermediate)
    yield fake
    fake.stop()
