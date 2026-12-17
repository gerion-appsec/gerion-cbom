# Security policy

## Report a vulnerability

Do not open a public issue. Use **Security → Report a vulnerability** in this repository, which opens a private conversation with the maintainers.

Include the version (`gerion-cbom --version`), what an attacker can do, and the smallest file or CBOM that shows it. You will be credited in the advisory unless you ask otherwise.

Fixes are released for the latest version only.

## What counts

gerion-cbom reads code and files that may be hostile. These are vulnerabilities:

- scanning, checking or viewing a file runs code, writes outside the report, or reaches the network;
- a key, a password or the credentials of a repository URL appear in any output;
- a crafted file or CBOM hangs or crashes the tool, so that a CI check can be avoided;
- a CBOM runs script in the viewer.

An algorithm that is missed or wrong is a normal bug. Please open an issue with the source snippet.
