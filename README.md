# Script to upload certificate to FRITZ!Box

This script allows to upload a certificate and a private key to a FRITZ!Box. It can be used after a new certificate was obtained via Let's Encrypt for example.

The idea was taken from https://gist.github.com/wikrie/f1d5747a714e0a34d0582981f7cb4cfb

There are two versions of the script:

- `fritzbox_upload_certificate.py` is the **Python version**. New features will only be added to this version.
- `fritzbox_upload_certificate.sh` is the original **shell version**. It is kept to ease migrating to the Python version, but it will not get new features. See [Migrating from the shell version](#migrating-from-the-shell-version).

## Installation

The Python version requires a FRITZ!Box with FRITZ!OS >= 7.24 and Python >= 3.10. It is available on [PyPI](https://pypi.org/project/fritzbox-upload-certificate/) and as wheel attached to each [GitHub Release](https://github.com/franzs/fritzbox_upload_certificate/releases). Either way, the [requests](https://requests.readthedocs.io/) library is installed automatically, and the command `fritzbox-upload-certificate` becomes available.

### With uv

[uv](https://docs.astral.sh/uv/) installs the command in an isolated environment:

```shell
uv tool install fritzbox-upload-certificate
```

Update it with `uv tool upgrade fritzbox-upload-certificate`. To run it once without installing it, use `uvx fritzbox-upload-certificate`.

### With pip

```shell
pip install fritzbox-upload-certificate
```

Update it with `pip install --upgrade fritzbox-upload-certificate`.

### From a GitHub Release

Both uv and pip can install the wheel attached to a GitHub Release, e.g. for version 0.1.0:

```shell
uv tool install https://github.com/franzs/fritzbox_upload_certificate/releases/download/v0.1.0/fritzbox_upload_certificate-0.1.0-py3-none-any.whl
```

### From the repository

To run the script directly from a clone of this repository, let uv take care of the dependencies:

```shell
uv run fritzbox_upload_certificate.py --help
```

When calling it from another directory, e.g. from a cron job or a deploy hook, pass the repository directory to uv:

```shell
uv run --project /path/to/fritzbox_upload_certificate /path/to/fritzbox_upload_certificate/fritzbox_upload_certificate.py --help
```

## Usage

You have to provide a baseurl for your FRITZ!Box, a username, a password, a fullchain file and a privkey file. This can be done using environment variables or command line options. Command line options have a higher precedence.

| Parameter | Environment          | Command line option |
| --------- | -------------------- | ------------------- |
| baseurl   | `FRITZBOX_BASEURL`   | `-b`, `--baseurl`   |
| username  | `FRITZBOX_USERNAME`  | `-u`, `--username`  |
| password  | `FRITZBOX_PASSWORD`  | `-p`, `--password`  |
| fullchain | `FRITZBOX_FULLCHAIN` | `-f`, `--fullchain` |
| privkey   | `FRITZBOX_PRIVKEY`   | `-k`, `--privkey`   |
| debug     | `FRITZBOX_DEBUG`     | `-d`, `--debug`     |

In addition, there is the command line option `--accept-default-certificate` for the first upload, see [First upload](#first-upload). The option `-V`, `--version` shows the installed version.

The certificate presented by the FRITZ!Box is verified. So use a baseurl with the hostname the certificate is issued for, e.g. `https://fritzbox.example.com`. Only `https` is supported. If no scheme is given, `https://` is used.

Before connecting to the FRITZ!Box, the script checks fullchain and privkey: the private key has to match the certificate, the certificate chain has to lead to a trusted CA, the certificate has to be valid and issued for the hostname of the baseurl. So fullchain has to contain the intermediate certificates, too.

The trusted CAs are the ones of [certifi](https://pypi.org/project/certifi/), as used by requests. For a certificate of a private CA, set the environment variable `REQUESTS_CA_BUNDLE` to a file (or directory) containing the CA certificates to trust instead. It is used for both checking the certificate before the upload and connecting to the FRITZ!Box.

For debugging set the environment variable `FRITZBOX_DEBUG` to any non-empty string or use the command line option `--debug`. The HTTP requests and responses will be written to a temporary file `fritzbox_debug.XXXXXXXX.log` in `$TMPDIR` (default `/tmp`) then. The script prints its location. The uploaded request body is never written to the debug file, as it contains the private key.

### First upload

Initially, the FRITZ!Box presents a self-signed default certificate, which cannot be verified. For the first upload, add the option `--accept-default-certificate`. The script then only checks that the FRITZ!Box presents a self-signed certificate issued for `fritz.box` and skips the verification for this run. Afterwards, it checks that the FRITZ!Box presents the uploaded certificate. If the FRITZ!Box presents another certificate, e.g. the one of a previous upload, the script refuses to run with this option.

**This check does not authenticate the FRITZ!Box.** Anyone able to intercept the connection could obtain the private key and a session on your FRITZ!Box. So only use this option for the first upload and in a network you trust.

### Exit codes

| Exit code | Meaning                                                                    |
| --------- | -------------------------------------------------------------------------- |
| 0         | The certificate was uploaded successfully.                                 |
| 1         | An error occurred, e.g. login failed or the certificate was not accepted.  |
| 2         | Invalid usage, e.g. an unknown option or a missing setting.                |

## Examples

Using command line options:

```shell
fritzbox-upload-certificate \
  --baseurl https://fritzbox.example.com \
  --username admin \
  --password secret \
  --fullchain ./certificates/fritzbox.example.com/fullchain.pem \
  --privkey ./certificates/fritzbox.example.com/privkey.pem
```

Using environment variables:

```shell
export FRITZBOX_BASEURL=https://fritzbox.example.com
export FRITZBOX_USERNAME=admin
export FRITZBOX_PASSWORD=secret
export FRITZBOX_FULLCHAIN=./certificates/fritzbox.example.com.crt
export FRITZBOX_PRIVKEY=./certificates/fritzbox.example.com.key
fritzbox-upload-certificate
```

## Limitations

Older Fritz!OS versions support RSA keys only. Newer versions support EC keys, too. EC key support was confirmed with Fritz!OS version 8.25. If a certificate cannot be imported, it is worth checking the key type.

The Python version logs in using the PBKDF2-based challenge-response login, which is available since FRITZ!OS 7.24. For older FRITZ!OS versions, use the shell version.

The shell version only implements the legacy MD5 challenge-response login. As login always happens over TLS, and MD5 is only used inside that encrypted channel, this is considered an acceptable trade-off, **provided you never disable certificate verification** (e.g. by running curl with `-k`/`--insecure`). PBKDF2 support will not be added to the shell version, which would require OpenSSL >= 3.0 (`openssl kdf`).

## Migrating from the shell version

The Python version accepts the same short options and environment variables as the shell version, with the following exceptions.

### No certpath any more

The option `-c` and the environment variable `FRITZBOX_CERTPATH` are gone. Pass the files in that directory explicitly instead:

| Shell version                         | Python version                                                      |
| ------------------------------------- | ------------------------------------------------------------------- |
| `-c ./certificates/fritzbox.example.com`         | `-f ./certificates/fritzbox.example.com/fullchain.pem -k ./certificates/fritzbox.example.com/privkey.pem` |
| `FRITZBOX_CERTPATH=./certificates/fritzbox.example.com` | `FRITZBOX_FULLCHAIN=./certificates/fritzbox.example.com/fullchain.pem`<br>`FRITZBOX_PRIVKEY=./certificates/fritzbox.example.com/privkey.pem` |

### Different exit codes

| Situation                          | Shell version | Python version |
| ---------------------------------- | ------------- | -------------- |
| Success                            | 0             | 0              |
| Error during upload                | 1             | 1              |
| Missing setting                    | 1             | 2              |
| Unknown option or missing argument | 64            | 2              |
| `-h`, `--help`                     | 64            | 0              |

### Different error messages

Several error messages have changed, e.g. for missing settings, unreadable files and connection errors. If you evaluate the error messages of the shell version, check them against the Python version.

### Other changes

- Login uses PBKDF2 instead of MD5. This requires FRITZ!OS >= 7.24. For older versions, keep using the shell version.
- Only `https` baseurls are accepted. A baseurl with `http://` is rejected.
- Requests time out after 30 seconds.
- The debug output has a different format and is written to `fritzbox_debug.XXXXXXXX.log`.
- Usernames containing special characters (e.g. `&` or spaces) are encoded properly.
- Passwords containing non-ASCII characters are supported.

## Development

The Python tooling is managed with [uv](https://docs.astral.sh/uv/). The same checks as in the CI workflow can be run locally:

```shell
uv run ruff check
uv run ruff format --check
uv run mypy
uv run pytest
```

The tests run against a fake FRITZ!Box on localhost with certificates generated on the fly, so no real FRITZ!Box is needed.

The shell version is checked with `shfmt --indent 2 --case-indent` and `shellcheck`.

## Tested with

| Device                    | FRITZ!OS | works? |
| ------------------------- | -------- | ------ |
| FRITZ!Box 5530 Fiber      | 7.81     | ✅     |
| FRITZ!Box 5590 Fiber      | 8.02     | ✅     |
| FRITZ!Box 6490 Cable      | 7.20     | ✅     |
| FRITZ!Box 6660 Cable      | 7.57     | ✅     |
| FRITZ!Box 6690 Cable      | 8.21     | ✅     |
| FRITZ!Box 7360            | 6.86     | ✅     |
| FRITZ!Box 7490            | 7.12     | ✅     |
| FRITZ!Box 7490            | 7.57     | ✅     |
| FRITZ!Box 7530 AX         | 7.57     | ✅     |
| FRITZ!Box 7580            | 7.30     | ✅     |
| FRITZ!Box 7590            | 7.29     | ✅     |
| FRITZ!Repeater 1200 AX    | 7.57     | ❌     |
| FRITZ!WLAN Repeater DVB-C | 7.01     | ✅     |

These results were obtained with the shell version. Let me know what your results are, especially with the Python version.

![GitHub](https://img.shields.io/github/license/franzs/fritzbox_upload_certificate)
