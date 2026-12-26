# Detection in files and TLS settings

Besides source code, a scan reads key material, deployment configuration and dependency manifests. `--no-material` turns all of this off.

Files ignored by `.gitignore` and hidden directories are skipped. The limit is 1 MiB per file, 4 MiB for manifests. A skipped file is reported in `gerion:cbom:scan-error`. Test fixtures count like any other file.

## Keys and certificates

| File | Result |
| --- | --- |
| `*.pem`, `*.crt`, `*.cer`, `*.der`, `*.key`, `*.pub`, SSH `id_*` | Certificates, private keys and public keys, in PEM, DER or OpenSSH form |
| `*.p12`, `*.pfx`, `*.jks` | The store type only: `PKCS12`, `JKS` or `JCEKS`. The contents are not read |

- **Certificate:** subject, issuer, validity, serial number (1.7), signature algorithm and public key. Copies of one certificate in several files are one component.
- **Key:** algorithm, size or curve, and format. An encrypted key gives only what its header or public part states.
- **Skipped:** certificate requests, revocation lists and parameters.

No key bytes or passwords are written to the output.

## Stores and credentials loaded in code

| Code | Result |
| --- | --- |
| Java `KeyStore.getInstance("PKCS12")` and its `load(stream, …)` | Keystore, with `loads <path>` when the stream names a file |
| Python pyca `pkcs12.load_*`, pyOpenSSL `crypto.load_pkcs12` | Keystore `PKCS12` |
| Python `SSLContext.load_cert_chain(certfile, keyfile)` | A `credential` linked to the scanned certificate and key. Marked unresolved if those files were not found |
| Python `SSLContext.load_verify_locations(cafile=…)` | An extra occurrence on each certificate in that file |

Password arguments are never read. A literal that does not look like a file path is not written.

## TLS configuration

| Source | Settings |
| --- | --- |
| Spring Boot `application*` and `bootstrap*` (`.properties`, `.yml`, `.yaml`) | `server.ssl` protocol, enabled protocols, ciphers, key store type and trust store type |
| nginx `*.conf` | `ssl_protocols`, `ssl_ciphers` |
| Apache httpd `*.conf` | `SSLProtocol` (including `all`, `+` and `-`), `SSLCipherSuite` |
| Java and Kotlin code | `SSLContext.getInstance`, `setEnabledProtocols`, `setEnabledCipherSuites`; connections of Apache HttpClient, Netty and `HttpsURLConnection`, as `TLS` when the call lists no version |
| Python code | `ssl` protocol and minimum versions, `set_ciphers`; gRPC TLS credentials, as `TLS` |

Each version is a `protocol` component:

| Written as | Reported as |
| --- | --- |
| `TLSv1`, `TLSv1_1`, `TLS1.2`, `PROTOCOL_TLSv1_2` | `TLSv1.0`, `TLSv1.1`, `TLSv1.2`, `TLSv1.2` |
| `TLS`, `SSL`, `SSLv23`, `PROTOCOL_TLS_CLIENT` | `TLS`, without a version |
| `SSLv3`, `SSLv2` | The same, as type `tls` |
| `DTLSv1.2` | The same, as type `dtls` in 1.7 and `other` in 1.6 |

Cipher settings are a `TLS` protocol whose `cipherSuites` use IANA names (`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`). An OpenSSL name that is not in the mapping table keeps its spelling. A string with keywords or exclusions is also kept whole in `gerion:cbom:cipher-string`.

Configuration is not expanded. A value with `${…}` or `{{ … }}` is an [unresolved asset](../cbom-format.md#unresolved-assets).

## Library versions

| Ecosystem | Manifests |
| --- | --- |
| Maven (Java, Kotlin) | `pom.xml` with properties and parent chain, `build.gradle`, `build.gradle.kts`, `libs.versions.toml` |
| PyPI (Python) | `requirements*.txt`, `pyproject.toml`, `uv.lock`, `poetry.lock` |

- Only exact versions count. Ranges, wildcards and dynamic versions are ignored.
- A lock file takes precedence over the other manifests.
- When several versions are declared, none is written.

File names are matched as build tools do: `A.JAVA` and `requirements.TXT` are ignored. Certificate, key and configuration names ignore case.

Tests: `tests/test_material.py`, `tests/test_check.py`.
