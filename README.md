# gerion-cbom

[![Tests](https://github.com/gerion-appsec/gerion-cbom/actions/workflows/test.yml/badge.svg?branch=develop)](https://github.com/gerion-appsec/gerion-cbom/actions/workflows/test.yml)
[![PyPI](https://img.shields.io/pypi/v/gerion-cbom?label=PyPI)](https://pypi.org/project/gerion-cbom/)
[![Python](https://img.shields.io/pypi/pyversions/gerion-cbom?label=Python)](https://pypi.org/project/gerion-cbom/)
[![CycloneDX](https://img.shields.io/badge/CycloneDX-1.6%20%7C%201.7-blue)](https://cyclonedx.org/specification/overview/)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](https://github.com/gerion-appsec/gerion-cbom/blob/develop/LICENSE)

**Find out which cryptography your code uses, what is already broken and what a quantum computer will break.**

![gerion-cbom scans a GitHub repository, lists its algorithms and rates them against the post-quantum policy](https://raw.githubusercontent.com/gerion-appsec/gerion-cbom/develop/docs/images/demo.gif)

gerion-cbom reads Java, Kotlin and Python source and writes a Cryptographic Bill of Materials (CBOM): every algorithm, key, certificate, TLS setting and crypto library, with the file and line where it appears. The output is standard [CycloneDX 1.6 or 1.7](https://cyclonedx.org/specification/overview/) JSON.

- **What is broken today?** MD5, DES, short RSA keys, TLS 1.0, tokens made with a predictable random generator.
- **What must migrate, and by when?** RSA and elliptic curves, with the dates of NIST IR 8547 or CNSA 2.0.
- **What can nobody tell from the code?** Algorithms chosen at runtime are listed for review, not hidden.

It only reads: nothing in the scanned project is built or executed, and a local scan does not use the network.

> **Using an AI agent?** Ask it to follow [docs/guides/agents.md](docs/guides/agents.md): it installs the tool, verifies it on a known sample, scans your project and explains the result.

## Contents

- [Install](#install)
- [Usage](#usage)
- [What it finds](#what-it-finds)
- [Limitations](#limitations)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License](#license)

## Install

With Python 3.12 or later, in a virtual environment:

```bash
python -m pip install gerion-cbom
gerion-cbom --version
```

There are wheels for Linux with glibc (x86-64 and ARM), macOS and Windows (x86-64). On other platforms pip builds from source, which needs [rustup](https://rustup.rs/) and a C compiler. To install a checkout, run `python -m pip install .` in it.

## Usage

Every command, option and value, with examples, is in the [command line reference](docs/reference/cli.md).

### Scan

```bash
# A local project: writes cbom.json and prints a summary
gerion-cbom /path/to/project

# A remote Git repository, at a tag, branch or commit
gerion-cbom scan https://github.com/org/repo@v2.1.0 -o repo.cbom.json
```

### Check against a policy

```bash
gerion-cbom check cbom.json --profile nist-ir-8547
```

Each asset gets a verdict:

| Verdict | Meaning | Fails the check |
| --- | --- | --- |
| `weak` | Broken today, without a quantum computer | yes |
| `quantum-vulnerable` | Breakable by a quantum computer, or below the profile's parameters | yes |
| `unknown` | Not identified: review the occurrence | no |
| `quantum-safe` | Meets the profile | no |
| `na` | Not judged by the profile | no |

The profiles are `default`, `nist-ir-8547` and `cnsa-2.0`. `check` exits 4 when an asset fails, writes SARIF for code scanning, and accepts CycloneDX JSON from other tools too. See [Check cryptography in CI](docs/guides/ci.md).

### Explore

```bash
gerion-cbom view cbom.json
```

Opens one offline HTML file with the inventory, a migration plan, the dependency graph and a comparison of two CBOMs.

### From Python

```python
import json
import gerion_cbom

bom = json.loads(gerion_cbom.scan_directory("/path/to/project"))
report = gerion_cbom.policy.evaluate_bom(bom, profile="nist-ir-8547")
```

## What it finds

- **Algorithms where the code uses them.** A name is traced through constants, fields, parameters and other files, not only read from literals.
- **Names from the CycloneDX registry.** `AES-256-GCM`, `RSA-PKCS1-1.5-SHA-256`, `ECDSA-P-384-SHA-384`: one component per algorithm, with its mode, padding, digest or curve when the code states them.
- **Files as well as code.** Certificates, keys and keystores, TLS settings of Spring, nginx and Apache, and library versions from Maven, Gradle and Python manifests. Key bytes and passwords are never written.
- **Reproducible output.** With `SOURCE_DATE_EPOCH` set, the same tree gives the same bytes.

### Supported languages and libraries

| Language | Libraries recognised from imports |
| --- | --- |
| Java, Kotlin | JCA/JCE, Bouncy Castle, Google Tink, AndroidX Security Crypto, OkHttp, Okio, Apache HttpClient, Netty, kotpass, Apache Commons Crypto, Conscrypt, XML Digital Signature, Apache Santuario, JJWT, jose4j, Nimbus JOSE+JWT, Auth0 java-jwt, Spring Security Crypto, Apache Shiro, liboqs-java, WebAuthn4J, OpenSAML, Password4j, WildFly Elytron, jBCrypt, argon2-jvm, AWS KMS SDK, LazySodium, Jasypt, Keyczar, EdDSA-Java |
| Python | pyca/cryptography, PyCryptodome, PyNaCl, python-ecdsa, Google Tink, Boto3/AWS, M2Crypto, Keyczar, python-jose, PyJWT, liboqs-python, argon2-cffi, bcrypt, passlib, PyOTP, pyOpenSSL, josepy, and the standard library (hashlib, hmac, secrets, ssl) |

New languages are added as plugins; see [Adding a language](docs/development/adding-a-language.md).

## Limitations

- Analysis is static. Algorithms that come from configuration, environment variables or reflection are reported as unresolved.
- Only Java, Kotlin (`.kt`) and Python source is scanned. Other languages in the same repository are ignored.
- Dependencies are listed, not opened.

[All limitations](docs/reference/limitations.md), and what to do about each.

## Documentation

| I want to | Read |
| --- | --- |
| Try it on a project, or have an agent do it | [Evaluate on a project](docs/guides/agents.md) |
| Run it in CI | [Check cryptography in CI](docs/guides/ci.md) |
| See every command, option, value and exit code | [Command line](docs/reference/cli.md) |
| Call it from Python or Rust | [API](docs/reference/api.md) |
| Understand the output | [CBOM format](docs/reference/cbom-format.md) and [policy](docs/reference/policy.md) |
| Know what is detected | [Java and Kotlin](docs/reference/detection/java-kotlin.md), [Python](docs/reference/detection/python.md), [files and TLS](docs/reference/detection/files-and-tls.md) |

Changes between versions are in the [changelog](CHANGELOG.md). To report a vulnerability, see the [security policy](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup, tests, conventions and [architecture](docs/development/architecture.md).

## License

gerion-cbom is free software, licensed under the [GNU Affero General Public License v3.0 or later](LICENSE) (`AGPL-3.0-or-later`). If you run a modified version as a network service, you must offer its source to the service's users. The CBOMs it produces are yours: the licence does not cover them. Third-party components and their licences are listed in [NOTICE](NOTICE).
