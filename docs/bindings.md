# Language bindings

soroauth ships six bindings besides the Go library itself: five under
[`bindings/`](../bindings) and the WebAssembly build under [`wasm/`](../wasm).
This page says, for each one, how you get it today and which platforms it runs
on. It is an index: each binding's own README is the source of truth for its
API, build steps and caveats. If this page and a README disagree, the README
wins — open an issue saying so.

## Install status at a glance

As checked on 2026-12-01, **none of the bindings is installable from a package
registry yet.** The only release tag is `v0.1.0`, and no binding has been
published since: `@soroauth/wasm` and `@soroauth/node` are not on npm,
`soroauth` is not on PyPI or crates.io, and `org.soroauth:soroauth-jvm` is not
on Maven Central. Several READMEs show the registry install command the release
workflows are built to serve; until a release actually publishes the package,
that command fails and the binding must be built from source.

| Binding           | Package name                | Install today     | Publishing path                                                | Operating systems     |
| ----------------- | --------------------------- | ----------------- | -------------------------------------------------------------- | --------------------- |
| [c](#c)           | `libsoroauth` (C ABI)       | Build from source | None; the shared library is build output, never distributed    | Linux, macOS          |
| [jvm](#jvm)       | `org.soroauth:soroauth-jvm` | Build from source | `release-jvm.yml` publishes to Maven Central on a `v*` tag     | Linux, macOS (native) |
| [node](#node)     | `@soroauth/node`            | Build from source | npm, tag-gated, with the prebuilds for four platforms          | Linux, macOS          |
| [python](#python) | `soroauth`                  | Build from source | `release-python.yml` publishes wheels to PyPI on a version tag | Linux, macOS          |
| [rust](#rust)     | `soroauth` (crate)          | Build from source | None; the crate is deliberately unpublished                    | Linux, macOS, Windows |
| [wasm](#wasm)     | `@soroauth/wasm`            | Build from source | npm, tag-gated (`ci-pre-release.yml` publishes prereleases)    | Any (browser or WASI) |

The native bindings — c, jvm's native symbols, node and python — load the Go
signing core as a `c-shared` library, which this repository builds only for
Linux and macOS. They do not run on Windows. The Rust crate is a native Rust
implementation with no shared library, and the wasm module runs wherever a
WebAssembly runtime does.

## c

- **Install:** build from source. `bindings/c/build.sh <out-dir>` writes
  `libsoroauth.so` (Linux) or `libsoroauth.dylib` (macOS) and the cgo-generated
  `libsoroauth.h`. It needs the Go toolchain and a C toolchain with cgo.
- **Platforms:** Linux and macOS, `x86_64` and `aarch64`. Windows is not
  supported.
- **Read next:** [bindings/c/README.md](../bindings/c/README.md) and its
  [threading contract](../bindings/c/THREADING.md).

## jvm

- **Install:** build from source. The README's Maven dependency
  (`org.soroauth:soroauth-jvm`) is what `release-jvm.yml` publishes on a `v*`
  tag, but no release has published it yet. Build with Maven from
  `bindings/jvm`; `native/build.sh` compiles the native library first.
- **Platforms:** the signing path is pure JVM and platform-independent; the two
  native symbols are bundled for Linux and macOS only. Requires JDK 22 or later.
- **Read next:** [bindings/jvm/README.md](../bindings/jvm/README.md).

## node

- **Install:** build from source. `npm install @soroauth/node` is the intended
  install once a release publishes the package with its prebuilds; today the
  package is not on npm. From a checkout, `npm install` in `bindings/node`
  builds the addon, which needs the Go toolchain, a C toolchain and `node-gyp`.
- **Platforms:** Linux and macOS, `x86_64` and `arm64`, Node.js 18 or later.
  Windows is not supported.
- **Known issue:** the package's own test suite crashes intermittently on macOS
  under `node:test`. See
  [#518](https://github.com/soroauth/soroauth-go/issues/518) and the
  [README section](../bindings/node/README.md#known-issue-macos-under-nodetest).
- **Read next:** [bindings/node/README.md](../bindings/node/README.md).

## python

- **Install:** build from source. `pip install soroauth` is what
  `release-python.yml` will serve once a tagged release publishes wheels; today
  the project is not on PyPI. From a checkout, build the shared library with
  `bindings/c/build.sh`, then `pip install -e .` in `bindings/python`.
- **Platforms:** Linux and macOS, `x86_64` and `aarch64` / `arm64`, Python 3.9
  or later. Windows is not supported.
- **Read next:** [bindings/python/README.md](../bindings/python/README.md).

## rust

- **Install:** build from source. The crate is deliberately not published to
  crates.io; depend on it by path or git from this repository.
- **Platforms:** Linux, macOS and Windows, and any target `stellar-xdr`
  supports. It is a native Rust implementation with no shared library.
- **Read next:** [bindings/rust/README.md](../bindings/rust/README.md).

## wasm

- **Install:** build from source. `npm install @soroauth/wasm` is the intended
  install once a release publishes the package; today it is not on npm.
  `wasm/build.sh` (or `make wasm`) builds the `js/wasm` and `wasip1` targets.
- **Platforms:** any browser or JavaScript runtime that can load a Go
  WebAssembly module, and any WASI runtime for the `wasip1` build.
- **Read next:** [wasm/README.md](../wasm/README.md) and
  [docs/browser.md](browser.md).

## Keeping this page complete

`TestBindingsIndexListsEveryBinding` (in `bindings_index_test.go`) fails when a
directory under `bindings/` has no `## <name>` section here, so a new binding
cannot land without stating how it is installed.
