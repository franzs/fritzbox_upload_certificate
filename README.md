# Script to upload certificate to FRITZ!Box

This script allows to upload a certificate and a private key to a FRITZ!Box via curl. It can be used after a new certificate was obtained via Let's Encrypt for example.

The idea was taken from https://gist.github.com/wikrie/f1d5747a714e0a34d0582981f7cb4cfb

## Usage

You have to provide a baseurl for your FRITZ!Box, a username, a password, a certpath to contain `fullchain.pem` and `privkey.pem`, or a fullchain and privkey file directly. This can be done using environment variables or command line options. Command line options have a higher precedence.

The certificate presented by the FRITZ!Box is verified. So use a baseurl with the hostname the certificate is issued for, e.g. `https://fritzbox.example.com`. If no scheme is given, `https://` is used.

| Parameter | Environment          | Command line option |
| --------- | -------------------- | ------------------- |
| baseurl   | `FRITZBOX_BASEURL`   | `-b`                |
| username  | `FRITZBOX_USERNAME`  | `-u`                |
| password  | `FRITZBOX_PASSWORD`  | `-p`                |
| certpath  | `FRITZBOX_CERTPATH`  | `-c`                |
| fullchain | `FRITZBOX_FULLCHAIN` | `-f`                |
| privkey   | `FRITZBOX_PRIVKEY`   | `-k`                |
| debug     | `FRITZBOX_DEBUG`     | `-d`                |

For debugging set the environment variable `FRITZBOX_DEBUG` to any non-empty string or use the command line option `-d`. The HTTP requests and responses will be written to a temporary file `fritzbox_debug.XXXXXX` in `$TMPDIR` (default `/tmp`) then. The script prints its location.

## Limitations

Older Fritz!OS versions support RSA keys only. Newer versions support EC keys, too. EC key support was confirmed with Fritz!OS version 8.25. If a certificate cannot be imported, it is worth checking the key type.

This script currently only implements the legacy MD5 challenge-response login. FRITZ!OS >= 7.24 also offers a PBKDF2-based login (via `login_sid.lua?version=2`), which is not supported yet. Computing a PBKDF2 response requires OpenSSL >= 3.0 (`openssl kdf`) which is not available at a large scale yet. As login always happens over TLS, and MD5 is only used inside that encrypted channel, this is considered an acceptable trade-off for now, **provided you never run curl with `-k`/`--insecure`**. PBKDF2 support may be added later once OpenSSL >= 3.0 is more widely available.

## Examples

Using command line options:

```shell
./fritzbox_upload_certificate.sh \
  -b https://fritzbox.example.com \
  -u admin \
  -p secret \
  -c ./certificates/fritzbox.example.com
```

or

```shell
./fritzbox_upload_certificate.sh \
  -b https://fritzbox.example.com \
  -u admin \
  -p secret \
  -f ./certificates/fritzbox.example.com.crt \
  -k ./certificates/fritzbox.example.com.key
```

Using environment variables:

```shell
export FRITZBOX_BASEURL=https://fritzbox.example.com
export FRITZBOX_USERNAME=admin
export FRITZBOX_PASSWORD=secret
export FRITZBOX_CERTPATH=./certificates/fritzbox.example.com
./fritzbox_upload_certificate.sh
```

or

```shell
export FRITZBOX_BASEURL=https://fritzbox.example.com
export FRITZBOX_USERNAME=admin
export FRITZBOX_PASSWORD=secret
export FRITZBOX_FULLCHAIN=./certificates/fritzbox.example.com.crt
export FRITZBOX_PRIVKEY=./certificates/fritzbox.example.com.key
./fritzbox_upload_certificate.sh
```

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

Let me know what your results are.

![GitHub](https://img.shields.io/github/license/franzs/fritzbox_upload_certificate)
