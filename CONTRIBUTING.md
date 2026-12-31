# Contributing to baseless

Bug reports, fixes and ideas are welcome, in Vietnamese or English. Please read the
[code of conduct](https://github.com/semi-system/.github/blob/main/CODE_OF_CONDUCT.md) first. Security problems do **not** go into an issue: see [SECURITY.md](SECURITY.md).

## Reporting a bug

Use the [issue form](https://github.com/semi-system/baseless/issues/new/choose). The exact image tag or digest and a way to reproduce the problem
help most. Everybody can read an issue: remove passwords, keys, addresses and hostnames first.

## Building and testing

Linux, Docker with BuildKit, `bash`, `curl`, `openssl` and `sha256sum` are required; on Windows use WSL.

```sh
make security          # unit tests and registry validation, no build needed
make tools
./.tools/bin/melange keygen keys/local-test.rsa
MELANGE_SIGNING_KEY="$PWD/keys/local-test.rsa" make packages
APKO_EXTRA_KEYRING="$PWD/keys/local-test.rsa.pub" make static
bash scripts/smoke-test.sh dist/baseless-static-x86_64.tar static
```

## What is easy to miss

- **Never commit a private key.** Files under `keys/` other than `baseless.rsa.pub` stay local.
- **Upstream Alpine versions live in `security/upstream.lock.json`.** Change them with
  `python3 scripts/update-upstream.py update`, not by hand; `check` fails when the files drift apart.
- **Hiding a glibc finding needs a reason** in `security/glibc.openvex.json`.
- **Pull requests are signed with a throwaway key** and publish nothing. Only `main` uses the release key.
- **Version bumps are automatic.** Renovate updates the pinned versions every week, so a pull request
  for one is only needed when it takes a code change as well.

## Pull requests

1. One focused change, from a branch of `main`.
2. Commit messages follow Conventional Commits (`fix:`, `feat:`, `ci:`, `docs:`).
3. The checks of the pull request pass. They build and scan, and publish nothing.
4. The description says what changes for whoever uses baseless, and how it was tested.

What you contribute is under the [Apache License 2.0](LICENSE), like the rest.
