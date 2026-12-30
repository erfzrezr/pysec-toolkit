<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./plate-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./plate-light.svg" />
  <img src="./plate-dark.svg" width="100%" alt="pysec-toolkit: HTTP header, TLS, CVSS v3.1 and JWT checks from the command line" />
</picture>

# pysec-toolkit

A Python command-line tool for four common security checks: HTTP security headers, TLS certificates and protocol versions, CVSS v3.1 base scores, and JWT inspection.

Checks: [workflow runs](https://github.com/erfzrezr/pysec-toolkit/actions/workflows/ci.yml)

## What it is

| Command | What it does |
|---|---|
| `pysec headers <url>` | Fetches a URL and audits CSP, HSTS, `X-Content-Type-Options`, clickjacking protection, `Referrer-Policy`, `Permissions-Policy`, cookie flags and headers that disclose software. |
| `pysec tls <host[:port]>` | Shows the certificate, days to expiry, host name match, trust, the negotiated protocol and cipher, and which of TLS 1.0 to 1.3 the server accepts. |
| `pysec cvss <vector>` | Computes a CVSS v3.1 base score with its breakdown, following the FIRST specification, including its `Roundup` function. |
| `pysec jwt <token>` | Decodes a token without verifying it and flags `alg: none`, missing or long expiry, and sensitive claims. Can test an HMAC signature against a wordlist. |

It needs Python 3.10 or later and has no runtime dependencies.

`headers` and `tls` connect to the target, and `jwt --secret-file` is a password-guessing check. Use them only on systems and tokens you are authorised to test.

## Quick start

```bash
git clone https://github.com/erfzrezr/pysec-toolkit.git
cd pysec-toolkit
python3 -m venv .venv
. .venv/bin/activate
pip install .
pysec --help
```

On Windows, activate with `.venv\Scripts\activate`.

Every command accepts `--json`. All except `cvss` accept `--fail-on {info,low,medium,high,never}` (default `medium`), so they can gate a pipeline:

| Exit code | Meaning |
|---|---|
| 0 | No finding at or above the threshold |
| 1 | At least one finding at or above the threshold |
| 2 | The check could not run: bad input, connection failure |

## Examples

The output below comes from local servers and example values, not from third-party sites.

### Headers

Python's built-in web server sets no security headers, which makes it a convenient target:

```bash
python3 -m http.server 8000 --bind 127.0.0.1 >/dev/null 2>&1 &
sleep 1
pysec headers http://127.0.0.1:8000/
kill $!
```

```text
URL     http://127.0.0.1:8000/
Status  200

SEVERITY  CHECK                      DETAIL
high      Strict-Transport-Security  page is served over plain HTTP, where HSTS has no effect
medium    Content-Security-Policy    missing
medium    Clickjacking               neither frame-ancestors nor X-Frame-Options is set
low       X-Content-Type-Options     missing
low       Server                     discloses SimpleHTTP/0.6 Python/3.12.16
info      Referrer-Policy            missing or not recognised, the browser default applies
info      Permissions-Policy         missing
```

Redirects are followed; `--no-redirects` audits the first response instead.

### TLS

A throwaway self-signed certificate served by OpenSSL:

```bash
dir=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -nodes -days 90 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout "$dir/key" -out "$dir/cert" 2>/dev/null
openssl s_server -accept 127.0.0.1:8443 -key "$dir/key" -cert "$dir/cert" -quiet 2>/dev/null &
sleep 1
pysec tls localhost:8443
kill $!
```

```text
Target       localhost port 8443
Subject      commonName=localhost
Issuer       commonName=localhost
SAN          DNS:localhost
Valid from   Dec 30 01:55:28 2026 GMT
Valid until  Mar 30 01:55:28 2027 GMT
Negotiated   TLSv1.3, TLS_AES_256_GCM_SHA384
TLSv1.0      rejected (TLSV1_ALERT_PROTOCOL_VERSION)
TLSv1.1      rejected (TLSV1_ALERT_PROTOCOL_VERSION)
TLSv1.2      accepted
TLSv1.3      accepted

SEVERITY  CHECK      DETAIL
high      Trust      self-signed certificate
ok        Validity   89 days left
ok        Host name  covered by subjectAltName
```

To trust a private CA, point OpenSSL at it: `SSL_CERT_FILE=ca.crt pysec tls host`.

### CVSS

```console
$ pysec cvss CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N
Vector                  CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N
Base score              6.1 (Medium)
Impact sub-score (ISS)  0.392
Impact                  2.727
Exploitability          2.835
```

### JWT

The token is an example signed with the word `secret`:

```console
$ printf 'password\nsecret\n' > words.txt
$ pysec jwt --secret-file words.txt eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI0MiIsImVtYWlsIjoidXNlckBleGFtcGxlLmNvbSIsImlhdCI6MTcwNDA2NzIwMCwiZXhwIjoxNzA2NjU5MjAwfQ.YX9CeAbP-H36uoQAHmBUURL4ZwItOOfPeygPfUmygbI
Header   {"alg": "HS256", "typ": "JWT"}
Payload  {"sub": "42", "email": "user@example.com", "iat": 1704067200, "exp": 1706659200}

SEVERITY  CHECK      DETAIL
high      Secret     signature verifies with line 2 of the wordlist
medium    Lifetime   expires 720 hours after iat, more than 24
low       Claims     email looks like personal data; anyone holding the token can read it
info      Algorithm  HS256 is symmetric; if verifiers expect a public key, check for alg confusion
info      Expiry     expired at 2024-01-31 00:00:00 UTC
```

Pass `-` instead of a real token to read it from standard input and keep it out of the shell history. The matching secret is reported by line number so that it does not end up in logs.

## What is inside

```text
src/pysec/
  cli.py        argument parsing, output and exit codes
  report.py     findings, severity scale, tables
  headers.py    HTTP fetch and header checks
  tls.py        certificate and protocol checks
  cvss.py       CVSS v3.1 base score
  jwt.py        token decoding and checks
tests/          one file per module, plus one that checks this README
.github/workflows/ci.yml
```

## How it is tested

```bash
pip install -e ".[dev]"
python -m pytest
ruff check .
ruff format --check .
mypy
```

- **CVSS:** 25 vectors with the scores published in the [FIRST CVSS v3.1 examples](https://www.first.org/cvss/v3.1/examples), hand-computed intermediate values, and malformed vectors.
- **Headers:** a local HTTP server with controlled responses, plus tables of header values for each check.
- **TLS:** local servers restricted to chosen protocol versions, with a CA and certificates generated during the test: valid, expired, not yet valid, wrong host name, untrusted. No key is stored in the repository.
- **JWT:** tokens built in the tests, and the signed example from RFC 7515.
- **README:** the CVSS and JWT examples above are executed and compared with the text.

CI runs the linters on Python 3.13 and the tests on Python 3.10 to 3.13.

## Limitations

- These are quick checks, not a scanner. No findings does not mean a site is secure, and severities are my own defaults for triage, not CVSS ratings.
- `headers` looks at one response to one GET request. Cookies set during a redirect or after login are not seen. The CSP checks cover common weaknesses only; they ignore `script-src-elem` and `script-src-attr`, and do not know which allowed hosts can be used to bypass a policy.
- `headers` refuses to continue if the site's certificate does not verify. Use `pysec tls` to find out why.
- `tls` can only test versions the local OpenSSL can offer. Otherwise it prints `not testable with this OpenSSL build`. "Rejected" means the handshake failed with everything OpenSSL can offer for that version, so a server that requires a client certificate can also show up as rejected; the reason is printed next to it.
- If `tls` cannot verify the chain, for example because the server only speaks TLS 1.0, it reports trust as not determined with medium severity.
- `tls` does not check revocation, key size, signature algorithm or individual cipher suites, and it does not do STARTTLS.
- To describe a certificate that fails verification, `tls` uses a private helper of Python's `ssl` module, because the standard library has no public one. It is exercised by the tests on every supported version.
- `cvss` handles base metrics only. Vectors with temporal or environmental metrics are rejected rather than partly scored.
- `jwt` never verifies RSA, ECDSA or EdDSA signatures. Sensitive claims are recognised by name, so expect misses and false alarms.

Part of [github.com/erfzrezr](https://github.com/erfzrezr)
