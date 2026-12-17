# Design decisions

Choices that are not obvious from the code, and why they were made. Open an issue before changing one.

## The CBOM holds facts, not verdicts

A CBOM says which cryptography a commit contains. Whether that is acceptable depends on the policy, which changes over time. `check` and the viewer evaluate it each time, so a stored CBOM never carries an outdated verdict and the same commit always gives the same document.

## Unknown algorithms are reported

When an algorithm is chosen at runtime, the CBOM has an `unresolved-*` asset at that line. Leaving it out would make an incomplete inventory look complete. When some callers are known but others may exist, as with a public method, both the known values and the unresolved asset appear.

## One component per asset

An algorithm used in a hundred places is one component with a hundred locations. Two findings are the same asset when every property that tells them apart is equal. If a property is known in one place and not in another, they stay separate, unless the missing value follows from the name.

## Predictable random generators count only where they make a secret

Most uses of `java.util.Random` or Python's `random` are harmless: delays, shuffling, test data. Reporting them all teaches people to ignore the result. They are reported as `weak` when the value becomes a key, IV, salt, nonce, token or password, and not in test sources.

## Everything else in test code is reported

A test key or certificate is still in the repository. The path shows where it is, and the viewer can filter it.

## Static analysis with fixed limits

Scanned code is never compiled or run, so a scan needs no working build and is safe on untrusted code. The cost is that types are not available: a class is recognised by its import. Values are followed for a limited number of calls, and a call that may receive too many different values is reported as unresolved.

## Keystores are listed, not opened

Reading one needs its password. CycloneDX has no type for them, so a keystore is related material of type `other` with the property `gerion:cbom:material-kind`.

## One spelling per protocol and cipher suite

Java, Python, OpenSSL and server configuration name the same thing differently. Protocols use one form (`TLSv1.2`) and cipher suites use their IANA names. An OpenSSL expression such as `HIGH:!aNULL` is not a suite, so it is kept in a property.

## Languages are compiled in

There is no plugin loading at run time. One binary gives one behaviour, and the compiler checks every language against the shared contract.

## AGPL with a contributor agreement

Whoever distributes a modified version, or offers it as a service, must publish their changes. Internal use has no such condition, and the CBOMs produced are not covered. The contributor agreement lets the copyright holder offer other licences too.
