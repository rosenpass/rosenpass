# Contributing to Rosenpass

## Releases and development revisions

The default `main` branch contains development work. For a published version,
use the source tag or prebuilt artifacts from the
[latest stable release](https://github.com/rosenpass/rosenpass/releases/latest).
The [`v0.2.x` branch](https://github.com/rosenpass/rosenpass/tree/v0.2.x) tracks
the 0.2 release line, but a branch can advance beyond a published release.
Use the release's exact tag when reproducing a problem in that version.

To build the release artifacts from a tagged revision:

```sh
# Replace this example with the tag from the release you want to build.
ROSENPASS_TAG=v0.2.3
git clone --branch "$ROSENPASS_TAG" --depth 1 https://github.com/rosenpass/rosenpass.git
cd rosenpass
nix build .#release-package
```

The `release-package` output is the same package built by the release workflow.
For contribution work, start from `main` and use the development tooling below.
When a change is also needed in a release line, identify the affected release
and discuss the backport target with the maintainers; do not assume that a fix
on `main` is already part of a released version.

## Tooling

When contributing to this project, you probably want to use this tooling:

1. [install Nix package manager](https://nixos.org/download/)
2. get all shell with all tooling prived by running `nix develop`

## Before opening PRs

Before opening PRs, please

1. format the code with `nix fmt`
2. format Rust code in MarkDown files with `./format_rust_code.sh --mode fix`
3. run tests with `RUST_MIN_STACK=8388608 cargo test --workspace --all-features`

When making a larger contribution, please run the code coverage tool. Keep in mind that many of Rosenpass' tests are doctests, so to get an accurate read on our code coverage, you have to include doctests which is done by running: `./coverage_report.sh`

If you are a first-time contributer, feel free to contact us before starting any work. Upfront coordination can be really useful for everyone involved.
