# Releasing

A version tag on `main` builds the wheels and the source archive, tests them, publishes them to PyPI and creates the GitHub release. Only a maintainer can do this.

## Choose the number

Versions follow [Semantic Versioning](https://semver.org/). Before 1.0, a breaking change raises the second number. These are breaking:

- a removed or renamed command, option, function or property;
- a changed default or exit code;
- a changed name or `bom-ref` for an asset that was already reported.

## Steps

1. **Check that `develop` is ready.** CI is green, the [comparison with the last release](benchmarks.md#compare-two-builds) has no unexplained difference, and every change a user could notice is in `CHANGELOG.md`. To compare with a release, use its tag in place of `develop`.

2. **Prepare the version** in a branch `feature/release-X.Y.Z`:
   - set it in `Cargo.toml` (`[workspace.package]`) and in `viewer/package.json`;
   - run `cargo update --workspace`, and `npm install --package-lock-only --ignore-scripts` in `viewer/`, to update the lock files;
   - in `CHANGELOG.md`, rename `[Unreleased]` to `[X.Y.Z] - YYYY-MM-DD` and add an empty `[Unreleased]` above it.

3. **Check it:**

   ```bash
   scripts/check.sh
   python scripts/release_notes.py vX.Y.Z    # prints the notes, or says what does not match
   ```

4. **Merge** into `develop`, and then `develop` into `main`, both with `--no-ff`.

5. **Rehearse.** In GitHub, run the *Release* workflow by hand on `main`. It builds and tests on Linux, macOS and Windows without publishing.

6. **Tag and push:**

   ```bash
   git switch main
   git tag -a vX.Y.Z -m "gerion-cbom X.Y.Z"
   git push origin main vX.Y.Z
   ```

7. **Approve** the `pypi` environment when the workflow asks for it.

8. **Verify** in a clean environment:

   ```bash
   python3 -m venv /tmp/release-check
   /tmp/release-check/bin/python -m pip install gerion-cbom==X.Y.Z
   /tmp/release-check/bin/gerion-cbom --version
   ```

9. **Update the action.** In [gerion-cbom-action](https://github.com/gerion-appsec/gerion-cbom-action), set the default of the `version` input in `action.yml` and in the README to `X.Y.Z`, wait for its CI, tag the next version of the action, move the `v1` tag to it and publish the release to GitHub Marketplace. A breaking change in the action's inputs takes a new major tag, `v2`.

## If something goes wrong

- **Before the approval:** delete the tag, fix the problem and tag again.
- **After publishing:** PyPI never accepts the same version twice. Yank the bad one on PyPI and release the next patch version.

## One-time setup

| Where | What |
| --- | --- |
| PyPI | A [trusted publisher](https://docs.pypi.org/trusted-publishers/) for this repository, workflow `release.yml`, environment `pypi`. No password is stored. |
| GitHub environments | `pypi`, with the maintainers as required reviewers and limited to tags `v*` |
| GitHub branches | `main` and `develop` protected: pull request and green CI required |
| GitHub security | Private vulnerability reporting, secret scanning with push protection, and Dependabot alerts |
| Pull requests | The bot that asks for the [contributor agreement](../../CONTRIBUTING.md#licence-and-contributor-agreement) |

The workflow does not publish from a private repository.
