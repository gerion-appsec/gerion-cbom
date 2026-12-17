# Limitations

An empty or clean CBOM does not prove that a project has no cryptography. Check these points before relying on one.

| Limit | Effect | What to do |
| --- | --- | --- |
| Only Java, Kotlin (`.kt`) and Python source is scanned | Other languages and Kotlin scripts (`.kts`) are ignored without a warning | Compare `gerion:cbom:files-scanned` with the project's size and list its languages |
| Analysis is static | Algorithms from configuration, environment variables or reflection are unknown | Review the [unresolved assets](cbom-format.md#unresolved-assets) by hand |
| Dependencies are not opened | Cryptography inside a library is not listed, only the library and what the project calls | Scan the library's own repository |
| Some libraries are known only by import | A `library` component appears without algorithms | Review how the project uses it |
| Values are followed up to 3 calls in Java and Kotlin, and not through function parameters in Python | Some algorithms stay unresolved | Review them by hand |
| `from module import *` is not resolved in Python | Calls through those names are missed; only the library is reported | Search the project for `import *` from a crypto library |
| Keystore contents are not read | Keystores are `unknown` | List them with `keytool` or `openssl` |
| Computed key sizes are omitted | An RSA or EC key may appear without its size | Check the occurrence |
| `.gitignore` is honoured | Ignored keys and configuration are not reported | Scan that path directly |
| Certificate expiry is not judged | An expired certificate is not denied | Read `notValidAfter` |
| JWT `none` and unverified decoding are properties, not assets | `check` does not deny them | Look for `gerion:cbom:jws-none` and `gerion:cbom:jws-unverified` |
| Predictable random generators are reported only where they produce a secret | Other uses are not listed | Use Bandit B311 or Sonar S2245 for a full audit |
