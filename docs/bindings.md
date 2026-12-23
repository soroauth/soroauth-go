# Language Bindings Index

This page lists all six language bindings for `soroauth`, their installation
status, and their platform support.

## c

- **Install Method:** Build from source using `go build -buildmode=c-shared` or
  the repository Makefile targets.
- **Platform Support:** Linux and macOS only.

## jvm

- **Install Method:** Build from source (`mvn compile` in `bindings/jvm`).
- **Platform Support:** Linux and macOS only (for native symbols).

## node

- **Install Method:** Build from source or local package path (`npm install`
  inside `bindings/node`). Currently unpublished on npm.
- **Platform Support:** Linux and macOS only.
- **Notes:** See [#518](https://github.com/soroauth/soroauth-go/issues/518)
  regarding the known macOS limitation in the Node binding with `node:test`
  crashes.

## python

- **Install Method:** Build from source / local editable install
  (`pip install .` in `bindings/python`). Unpublished on PyPI.
- **Platform Support:** Linux and macOS only.

## rust

- **Install Method:** Build from source or add via local path in `Cargo.toml`.
  Unpublished on crates.io.
- **Platform Support:** Cross-platform (Rust native library).

## wasm

- **Install Method:** Installed via npm (`@soroauth/wasm`).
- **Platform Support:** Cross-platform (WebAssembly / browser / Node.js
  runtime).
