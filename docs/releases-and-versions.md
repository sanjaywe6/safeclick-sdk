# Releases, versions and compatibility

## What a release is

A release is a GitHub release of your repository, tagged `v<version>`, with five files:

| File | What it is |
|---|---|
| `<dist>-<version>-py3-none-any.whl` | Your package as a pure-Python wheel, built reproducibly, with one `safeclick.extensions` entry point |
| `safeclick.json` | A copy of the manifest, for people reading the release |
| `release.json` | `{"format": "safeclick-release/1", "extension", "version", "tag", "branch", "commit", "wheel", "wheel_sha256"}`: what was built, from which commit and branch |
| `release.json.sig` | The Ed25519 signature over the exact bytes of `release.json` |
| `SHA256SUMS` | Checksums of the other files |

SafeClick installs from `release.json`, its signature and the wheel. The signature covers `release.json`, which
names the wheel's SHA-256, so it protects the wheel too.

## Your signing key

Releases are signed with an Ed25519 key that only you hold. SafeClick trusts its public key for your repository.

1. **Make the key once, outside the extension's folder:**

   ```
   safeclick-ext keygen --out ../safeclick-release-key.pem
   ```

   It prints the public key and its fingerprint, and writes the private key to the new file. Signing and key
   generation need the `[dev]` extra, which the install line in the [quick start](README.md#quick-start) includes.
2. **Give the public key to SafeClick.** When SafeClick's staff connect your repository, they add the public key as a
   trusted signing key. Send it through the channel SafeClick gives you, and compare the fingerprint.
3. **Put the private key in the GitHub secret** `SAFECLICK_RELEASE_SIGNING_KEY` (Settings, Secrets and variables,
   Actions; or, better, in the `release` environment's secrets), pasting the whole file.
4. **Delete the local file.** Never commit it, send it or paste it anywhere else. Anyone holding it can sign releases
   in your name.

The template's `.gitignore` ignores `*.pem`, `*.key` and `safeclick-release-key.pem`. `check` and `build` refuse to
run while a private key file is anywhere in the project folder; they find one by its name or by a PEM private-key
block in any file. `check --release` also looks inside the wheel.

**If the key leaks:** tell SafeClick at once so that it revokes the key (releases it signed are then refused with
`key_revoked`). Make a new key, give SafeClick the new public key, replace the secret and release again.

## Releasing with the template's workflows

`safeclick-ext new` creates two GitHub workflows. They use pinned versions of GitHub's actions and install this SDK
from its GitHub tag.

**`.github/workflows/check.yml`** runs on every push and pull request: install the SDK, `safeclick-ext check`,
`safeclick-ext run` and the unit tests. It has read-only permissions and no secrets.

**`.github/workflows/release.yml`** runs only when you push a tag `v*`:

1. it stops unless the tagged commit is on your default branch;
2. it installs the SDK and runs `safeclick-ext check`;
3. it builds the release (`safeclick-ext build`) from the tagged commit and the default branch;
4. it stops unless the tag is `v` plus the version in `safeclick.json`;
5. it signs `release.json` (`safeclick-ext sign --key-env SAFECLICK_RELEASE_SIGNING_KEY`). Only this step receives the
   secret, and nothing prints it;
6. it checks the signed release (`safeclick-ext check --release dist`);
7. it publishes the GitHub release with the files in `dist/`.

The job runs in a GitHub environment called `release`. In your repository's settings, you can protect that
environment so that only `v*` tags may use it, and keep the secret there.

To release:

```
# raise "version" in src/<package>/safeclick.json and in pyproject.toml, then:
git commit -am "Release 0.2.0"
git push
git tag v0.2.0
git push origin v0.2.0
```

## Releasing by hand

The same steps work without GitHub Actions:

```
safeclick-ext check
safeclick-ext build                    # needs a clean, committed tree on the release branch
safeclick-ext sign --dist dist --key-file ../safeclick-release-key.pem
safeclick-ext check --release dist --public-key-file ../release-public-key.txt --branch main
```

`release-public-key.txt` holds the public key `keygen` printed. Then create the GitHub release for the tag `v<version>` and attach every file in `dist/`. `build` writes the files to
`dist/` (or `--out`), reads the commit and branch from git (or `--commit` and `--branch`), refuses a commit that isn't
on the branch, and refuses uncommitted changes (unless you pass `--allow-dirty`, which makes a wheel that doesn't match
the commit).

## SafeClick's review and publishing

1. **Connecting a repository.** SafeClick's staff add your repository as a source once, naming the branch it follows
   (your default branch) and trusting your public key.
2. **Each release.** SafeClick finds the new release on GitHub, downloads `release.json`, `release.json.sig` and the
   wheel, and makes the checks listed in [what the installer refuses](limits-and-refusals.md#what-the-installer-refuses).
   These include the signature, the wheel's digest, the tag, the branch, and that the tag on GitHub points at the
   signed commit on that branch. If all pass, SafeClick stages the build.
3. **Review.** SafeClick's staff review the staged build and verify it.
4. **Publish.** Only SafeClick's staff publish a verified build to the catalogue. Organisations then install it, choose
   the assets it covers and switch its modules on or off. Uninstalling keeps the extension's data.

### What only the server knows

`safeclick-ext check` makes every check that doesn't need SafeClick's server. These depend on the server and are
checked only there:

- whether the extension id, or a top-level package name, is already used there (`name_clash`);
- whether the version is newer than the installed one (`not_newer`);
- whether the tag on GitHub points at the signed commit (`commit_mismatch`), and whether that commit is on the followed
  branch (`not_on_branch`; `build` checks it in your local repository);
- whether the GitHub release is a pre-release (`wrong_channel`), and whether the signing key was revoked
  (`key_revoked`);
- the review itself, and the decision to publish.

The dev kit also can't reproduce SafeClick's real executor isolation. It uses your system's font instead of
SafeClick's in `preview`.

## Versions and compatibility

### Your extension's version

`version` in `safeclick.json` is `MAJOR.MINOR.PATCH`, equal to `pyproject.toml`'s version. Each release must be newer
than the one installed. The tag is `v<version>`.

- **PATCH** for fixes that change no stored data and no findings;
- **MINOR** for new checks, rules, views or fields;
- **MAJOR** when stored data changes shape in a way old views can't read, or checks are removed.

When a record kind's shape changes, raise that kind's `version` too (see [storage](storage-modules-addons.md#versions-retention-and-uninstalling)).

### The SDK's version

The SDK's contract version is `safeclick_sdk.SDK_VERSION` (1.3.0 today). It follows semantic versioning:

- a **minor** version adds to the contract (a new helper, block type, field, operation kind or vocabulary value)
  without breaking what exists;
- a **major** version may remove or change something.

Your manifest's `sdk` gives the range you support, with both bounds: `">=1.3.0,<2.0.0"`. SafeClick installs your
extension only when its own SDK version is inside that range (otherwise `sdk_incompatible`). `safeclick-ext new` sets
the range from the SDK you create the project with: from that minor version up to the next major version.

```python
from safeclick_sdk.version import SDK_VERSION, parse_range, is_compatible

is_compatible(">=1.3.0,<2.0.0", SDK_VERSION)    # True
```

- Raise the lower bound when you start using something a newer SDK added, such as a new block type. `check` refuses a
  manifest whose range doesn't include the SDK you are using.
- Don't widen the upper bound past the next major version before you have tested with it.
- The template's workflows install the SDK at the version the project was created with. Change the tag in both
  workflows when you move to a newer SDK.

SafeClick's own checks keep its vocabulary (asset types, categories, severities, icons, operation kinds and view
blocks) equal to the SDK's, so a manifest that validates with the SDK validates the same way in SafeClick.

### Requesting a new block type or operation kind

Block types, operation kinds and vocabulary values are part of the contract. They come in a new SDK version together
with SafeClick's support for them, never from an extension. Open an issue in the SDK's repository describing what you
need and why the existing ones don't cover it. For a block type, see
[requesting a new block type](view-blocks.md#requesting-a-new-block-type). For an operation kind, describe the network
exchange, its target, and what it reads. SafeClick adds network operations only when they can be performed safely
through its own network layer.
