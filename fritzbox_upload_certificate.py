#!/usr/bin/env python3

# Copyright (C) 2020 Franz Schwartau
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

"""Upload a certificate and a private key to a FRITZ!Box."""

from __future__ import annotations

import argparse
import hashlib
import logging
import os
import re
import signal
import socket
import ssl
import sys
import tempfile
import time
import urllib.parse
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import TYPE_CHECKING

import requests
import urllib3

if TYPE_CHECKING:
    from typing_extensions import Self

log = logging.getLogger("fritzbox_upload_certificate")

TIMEOUT = 30  # seconds

INVALID_SID = "0" * 16
CHALLENGE_VERSION = "2"
PBKDF2_CHALLENGE = re.compile(
    rf"{CHALLENGE_VERSION}\$([0-9]+)\$([0-9a-f]+)\$([0-9]+)\$([0-9a-f]+)", re.IGNORECASE
)
# FRITZ!OS uses 60000 and 6000 iterations. Too few would make the response easy
# to crack, too many would make the calculation take very long.
PBKDF2_ITERATIONS = range(1_000, 1_000_001)


class FritzBoxError(Exception):
    """Raised when an interaction with the FRITZ!Box fails."""


class FritzBox:
    """Session with the web interface of a FRITZ!Box.

    Use it as a context manager to make sure the session is logged out:

        with FritzBox(baseurl).login(username, password) as box:
            box.upload_certificate(bundle)
    """

    def __init__(self, baseurl: str, accept_default_certificate: bool = False) -> None:
        self.baseurl = normalize_baseurl(baseurl)
        self.sid: str | None = None
        self.session = requests.Session()
        self.session.hooks["response"].append(_log_exchange)

        if accept_default_certificate:
            if not presents_default_certificate(self.baseurl):
                raise FritzBoxError(
                    "FRITZ!Box does not present its default certificate."
                )
            # Passed to each request, as REQUESTS_CA_BUNDLE would override it.
            self.session.verify = False
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.logout()
        self.session.close()

    def _call_login_sid(self, **params: str) -> ET.Element:
        """Call login_sid.lua, which handles challenge, login and logout.

        Returns the parsed SessionInfo XML of the response.
        """
        # The challenge is requested via GET, login and logout data is POSTed.
        response = self.session.request(
            "POST" if params else "GET",
            f"{self.baseurl}/login_sid.lua",
            params={"version": CHALLENGE_VERSION},
            data=params or None,
            timeout=TIMEOUT,
            verify=self.session.verify,
        )
        response.raise_for_status()
        try:
            return ET.fromstring(response.content)
        except ET.ParseError as e:
            raise FritzBoxError(f"Invalid response from {response.url}: {e}") from e

    def login(self, username: str, password: str) -> Self:
        challenge = self._call_login_sid().findtext("Challenge") or ""
        if not challenge.startswith(f"{CHALLENGE_VERSION}$"):
            raise FritzBoxError(
                "FRITZ!Box does not offer PBKDF2 login. FRITZ!OS >= 7.24 is required."
            )

        sid = self._call_login_sid(
            username=username, response=pbkdf2_response(challenge, password)
        ).findtext("SID")
        if not sid or sid == INVALID_SID:
            raise FritzBoxError("Login failed.")

        self.sid = sid
        return self

    def logout(self) -> None:
        if self.sid is None:
            return

        sid, self.sid = self.sid, None
        try:
            self._call_login_sid(logout="1", sid=sid)
        except (requests.RequestException, FritzBoxError) as e:
            log.warning("Logout failed: %s", e)

    def upload_certificate(self, bundle: str) -> None:
        if self.sid is None:
            raise FritzBoxError("Not logged in.")

        try:
            start = bundle.index(ssl.PEM_HEADER)
            end = bundle.index(ssl.PEM_FOOTER, start) + len(ssl.PEM_FOOTER)
            certificate = ssl.PEM_cert_to_DER_cert(bundle[start:end])
        except ValueError:
            raise FritzBoxError("No certificate found in fullchain.") from None

        response = self.session.post(
            f"{self.baseurl}/cgi-bin/firmwarecfg",
            data={"sid": self.sid},
            files={
                "BoxCertImportFile": ("BoxCert.pem", bundle, "application/octet-stream")
            },
            timeout=TIMEOUT,
            verify=self.session.verify,
        )
        response.raise_for_status()

        # The import succeeded if the FRITZ!Box presents the new certificate.
        url = urllib.parse.urlsplit(self.baseurl)
        address = (url.hostname or "", url.port or 443)
        for _ in range(5):
            try:
                presented = ssl.get_server_certificate(address, timeout=TIMEOUT)
                if ssl.PEM_cert_to_DER_cert(presented) == certificate:
                    return
            except OSError as e:
                log.debug("Cannot get certificate presented by FRITZ!Box: %s", e)
            time.sleep(1)

        raise FritzBoxError(
            "Could not import certificate. Maybe an unsupported key type was used. "
            "Older Fritz!OS versions support RSA keys only."
        )


def pbkdf2_response(challenge: str, password: str) -> str:
    """Calculate the response to a PBKDF2 challenge.

    The challenge has the format "2$<iter1>$<salt1>$<iter2>$<salt2>", see AVM's
    technical note "Session-IDs im FRITZ!Box Webinterface".
    """
    match = PBKDF2_CHALLENGE.fullmatch(challenge)
    if not match:
        raise FritzBoxError(f"Invalid challenge received: {challenge}")
    iter1, salt1, iter2, salt2 = match.groups()
    rounds1, rounds2 = int(iter1), int(iter2)
    if rounds1 not in PBKDF2_ITERATIONS or rounds2 not in PBKDF2_ITERATIONS:
        raise FritzBoxError(
            f"Implausible number of iterations in challenge: {challenge}"
        )
    try:
        hash1 = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt1), rounds1
        )
        hash2 = hashlib.pbkdf2_hmac("sha256", hash1, bytes.fromhex(salt2), rounds2)
    except ValueError as e:  # odd number of hex digits
        raise FritzBoxError(f"Invalid challenge received: {challenge}") from e
    return f"{salt2}${hash2.hex()}"


def _log_exchange(response: requests.Response, *args: object, **kwargs: object) -> None:
    """Log request and response headers and the response body.

    The request body is not logged as it contains the private key.
    """
    if not log.isEnabledFor(logging.DEBUG):
        return

    request = response.request
    log.debug(
        "Request: %s %s\n%s\n\nResponse: %s %s\n%s\n\n%s",
        request.method,
        request.url,
        _format_headers(request.headers),
        response.status_code,
        response.reason,
        _format_headers(response.headers),
        response.text,
    )


def _format_headers(headers: Mapping[str, str]) -> str:
    return "\n".join(f"  {name}: {value}" for name, value in headers.items())


def normalize_baseurl(baseurl: str) -> str:
    """Strip a trailing slash and default to https if no scheme is given."""
    baseurl = baseurl.rstrip("/")
    return baseurl if "://" in baseurl else f"https://{baseurl}"


def presents_default_certificate(baseurl: str) -> bool:
    """Check if the FRITZ!Box presents its self-signed default certificate.

    This is a plausibility check only. It does not authenticate the FRITZ!Box.
    """
    url = urllib.parse.urlsplit(baseurl)
    address = (url.hostname or "", url.port or 443)
    try:
        pem = ssl.get_server_certificate(address, timeout=TIMEOUT)
        # a self-signed certificate validates against itself
        context = ssl.create_default_context(cadata=pem)
        context.check_hostname = False
        with (
            socket.create_connection(address, timeout=TIMEOUT) as sock,
            context.wrap_socket(sock, server_hostname=address[0]) as tls,
        ):
            names = tls.getpeercert().get("subjectAltName", ())  # type: ignore[union-attr]
    except (OSError, ValueError) as e:
        log.debug("Cannot check certificate presented by FRITZ!Box: %s", e)
        return False
    return ("DNS", "fritz.box") in names


def verify_certificate(fullchain: Path, privkey: Path, hostname: str) -> None:
    """Verify certificate and private key before uploading them.

    A TLS handshake in memory checks that the private key matches the
    certificate, the chain up to a trusted CA, the validity period and that the
    certificate is valid for the hostname.
    """

    def no_password() -> str:
        raise FritzBoxError("Encrypted private keys are not supported.")

    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(fullchain)
    except ssl.SSLError:
        raise FritzBoxError(f"No valid certificate found in {fullchain}.") from None

    try:
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(fullchain, privkey, password=no_password)
        # trust the same CAs as requests does
        ca = (
            os.environ.get("REQUESTS_CA_BUNDLE")
            or os.environ.get("CURL_CA_BUNDLE")
            or requests.utils.DEFAULT_CA_BUNDLE_PATH
        )
        client = ssl.create_default_context(
            cafile=None if os.path.isdir(ca) else ca,
            capath=ca if os.path.isdir(ca) else None,
        )
        to_server, to_client = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls_client = client.wrap_bio(to_client, to_server, server_hostname=hostname)
        tls_server = server.wrap_bio(to_server, to_client, server_side=True)
        for _ in range(10):
            done = 0
            for tls in (tls_client, tls_server):
                try:
                    tls.do_handshake()
                    done += 1
                except ssl.SSLWantReadError:
                    pass
            if done == 2:
                return
    except ssl.SSLCertVerificationError as e:
        raise FritzBoxError(f"Invalid certificate: {e.verify_message}") from None
    except ssl.SSLError:
        raise FritzBoxError(
            f"Invalid private key in {privkey}, or it does not match the certificate."
        ) from None
    raise FritzBoxError("Cannot verify certificate.")


def read_bundle(fullchain: Path, privkey: Path) -> str:
    """Concatenate certificate chain and private key, dropping empty lines."""
    lines = [
        line
        for path in (fullchain, privkey)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return "\n".join(lines) + "\n"


def get_version() -> str:
    """Return the version of the installed package."""
    try:
        return version("fritzbox-upload-certificate")
    except PackageNotFoundError:
        return "unknown"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    env = os.environ.get

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "-b", "--baseurl",
        default=env("FRITZBOX_BASEURL"),
        help="base URL of the FRITZ!Box, https:// is assumed if no scheme is given "
        "(env: FRITZBOX_BASEURL)",
    )  # fmt: skip
    parser.add_argument(
        "-u", "--username",
        default=env("FRITZBOX_USERNAME"),
        help="username for login (env: FRITZBOX_USERNAME)",
    )  # fmt: skip
    parser.add_argument(
        "-p", "--password",
        default=env("FRITZBOX_PASSWORD"),
        help="password for login (env: FRITZBOX_PASSWORD)",
    )  # fmt: skip
    parser.add_argument(
        "-f", "--fullchain",
        type=Path,
        default=env("FRITZBOX_FULLCHAIN"),
        help="file containing the certificate and its chain (env: FRITZBOX_FULLCHAIN)",
    )  # fmt: skip
    parser.add_argument(
        "-k", "--privkey",
        type=Path,
        default=env("FRITZBOX_PRIVKEY"),
        help="file containing the private key (env: FRITZBOX_PRIVKEY)",
    )  # fmt: skip
    parser.add_argument(
        "-d", "--debug",
        action="store_true",
        default=bool(env("FRITZBOX_DEBUG")),
        help="write HTTP requests and responses to a temporary file (env: FRITZBOX_DEBUG)",
    )  # fmt: skip
    parser.add_argument(
        "-V", "--version", action="version", version=f"%(prog)s {get_version()}"
    )
    parser.add_argument(
        "--accept-default-certificate",
        action="store_true",
        help="accept the self-signed default certificate of the FRITZ!Box without "
        "verification, for the first upload only",
    )

    args = parser.parse_args(argv)

    missing = [
        name
        for name in ("baseurl", "username", "password", "fullchain", "privkey")
        if not getattr(args, name)
    ]
    if missing:
        parser.error(f"missing required settings: {', '.join(missing)}")

    if urllib.parse.urlsplit(normalize_baseurl(args.baseurl)).scheme != "https":
        parser.error("baseurl must use https")

    # environment defaults are not passed through `type`
    args.fullchain = Path(args.fullchain)
    args.privkey = Path(args.privkey)

    return args


def setup_debug_logging() -> Path:
    """Send all debug output (including urllib3's) to a temporary file."""
    fd, name = tempfile.mkstemp(prefix="fritzbox_debug.", suffix=".log")
    os.close(fd)
    logging.basicConfig(
        filename=name,
        level=logging.DEBUG,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    # requests' encoding detection is too chatty to be useful here
    logging.getLogger("charset_normalizer").setLevel(logging.WARNING)
    return Path(name)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if args.debug:
        print(f"Debug output will be written to {setup_debug_logging()}")
    else:
        logging.basicConfig(format="%(levelname)s: %(message)s")

    # make sure we log out when being terminated
    signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(128 + signum))

    try:
        bundle = read_bundle(args.fullchain, args.privkey)
    except OSError as e:
        sys.exit(f"Cannot read certificate files: {e}")

    hostname = urllib.parse.urlsplit(normalize_baseurl(args.baseurl)).hostname or ""
    try:
        verify_certificate(args.fullchain, args.privkey, hostname)
    except FritzBoxError as e:
        sys.exit(str(e))

    try:
        fritzbox = FritzBox(args.baseurl, args.accept_default_certificate)
        with fritzbox.login(args.username, args.password) as box:
            box.upload_certificate(bundle)
    except requests.exceptions.SSLError as e:
        hint = ""
        if presents_default_certificate(normalize_baseurl(args.baseurl)):
            hint = (
                "\nThe FRITZ!Box presents its self-signed default certificate. "
                "For the first upload, use --accept-default-certificate."
            )
        sys.exit(f"Communication with FRITZ!Box failed: {e}{hint}")
    except requests.RequestException as e:
        sys.exit(f"Communication with FRITZ!Box failed: {e}")
    except FritzBoxError as e:
        sys.exit(str(e))

    return 0


if __name__ == "__main__":
    sys.exit(main())
