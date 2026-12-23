# Reproducible builds

A release here ships five CLI binaries, one per target. This document is how
anyone — including someone who does not trust the CI that built them — rebuilds
those exact bytes from the tagged source and checks that they match. Provenance
says who built an artifact; reproducibility is what lets a stranger check what
was built.

## The build command

The one command is [`scripts/reproduce.sh`](../scripts/reproduce.sh). It builds
every target from a git ref with the deterministic flags below and writes a
`checksums.txt` beside the binaries:

```sh
scripts/reproduce.sh v0.5.0 reproduced   # <ref> [outdir], outdir defaults to ./reproduced
```

The targets are `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`,
and `windows/amd64`, exactly the matrix in
[`.github/workflows/release.yml`](../.github/workflows/release.yml). Inside,
each target is built with:

```sh
CGO_ENABLED=0 GOOS=<goos> GOARCH=<goarch> \
  go build -trimpath -buildvcs=false \
  -ldflags="-s -w -X main.version=<tag> -X main.commit=<commit> -X main.date=<commit date>" \
  -o soroauth-<goos>-<goarch> ./cmd/soroauth
```

## What makes it reproducible

Non-determinism has a small number of sources, and each is neutralised rather
than hoped about. If a rebuild stops matching, one of these was reintroduced.

| Source                            | Why it is non-deterministic                                                             | How it is neutralised                                                                                                                                              |
| --------------------------------- | --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Absolute build paths              | Go records the directory it was built in                                                | `-trimpath`                                                                                                                                                        |
| VCS stamping                      | Go embeds the revision and a dirty bit by default                                       | `-buildvcs=false`                                                                                                                                                  |
| Build timestamp                   | `main.date` from the wall clock changes every run                                       | It is the tagged commit's committer date (`git show -s --format=%cI`), so the same tag always stamps the same value; `SOURCE_DATE_EPOCH` is set from the same time |
| Toolchain patch version           | `runtime.Version()` is compiled into the binary and a newer patch emits different bytes | The rebuilding workflow installs the toolchain `go.mod` declares (`go 1.26.3`); the release, wasm and rebuild jobs all use `go-version-file: go.mod`               |
| Host C toolchain                  | cgo pulls in the host's compiler and libc                                               | `CGO_ENABLED=0`                                                                                                                                                    |
| Module contents                   | A floating dependency could change between builds                                       | `go.sum` pins every module; `GOFLAGS` is not set, so module mode is the default                                                                                    |
| Build ID                          | Derived from the inputs, which are now fixed                                            | Left to Go; with the inputs fixed it is fixed. It is deliberately not overridden, which would defeat the build cache for no gain                                   |
| `git describe --dirty` in the CLI | A dirty worktree changes the version string                                             | The release stamps the tag, never `--dirty`; `scripts/reproduce.sh` uses `git describe` without `--dirty`                                                          |

## Verifying a release

Third-party steps, from a clean checkout of the repository:

```sh
# 1. Download the published checksums and the exact tag.
gh release download v0.5.0 --pattern checksums.txt --dir published
git fetch --tags

# 2. Rebuild from the tag with the documented command.
git checkout v0.5.0
scripts/reproduce.sh v0.5.0 reproduced

# 3. Compare. Any difference means the published bytes are not what the tag
#    builds; a match means they are.
diff -u <(sort -k2 published/checksums.txt) <(sort -k2 reproduced/checksums.txt)
```

CI runs these same steps automatically. The `reproduce` job in
[`.github/workflows/reproducible.yml`](../.github/workflows/reproducible.yml)
runs when a release is published, weekly on a schedule, and on demand against
any tag. It is a rebuild by a job separate from the one that built the release,
so it is an independent check rather than the builder confirming itself.

Locally, `make reproducible-check` builds every target twice from `HEAD` with
`scripts/reproduce.sh` and fails if the two checksum lists differ. The release
publishes `checksums.txt` over the five platform binary asset names
(`soroauth-<os>-<arch>[.exe]`), and the `reproduce` job diffs that asset against
the clean rebuild.

## The wasm artifacts

The signing core ships twice: `soroauth.wasm` for a JavaScript host (browser or
Node with `wasm_exec.js`) and `soroauth.wasi.wasm` for a WASI runtime with no
JavaScript engine. Both are rebuilt from the tag and published with a digest,
because the browser artifact is the one a consumer is least able to audit for
themselves.

The command is [`scripts/reproduce-wasm.sh`](../scripts/reproduce-wasm.sh):

```sh
scripts/reproduce-wasm.sh v0.5.0 reproduced-wasm   # <ref> [outdir]
```

It extracts `<ref>` with `git archive` (so a dirty checkout cannot contribute a
byte), runs `wasm/build.sh` twice, and fails if the two builds differ before
doing anything else. It then writes `soroauth-wasm-checksums.txt` beside copies
of the artifacts. The release attaches that file as
`soroauth-wasm-checksums.txt`, and the npm package ships the same `SHA256SUMS`
inside `dist/`.

`wasm/build.sh` builds both targets with:

```sh
GOOS=js     GOARCH=wasm go build -trimpath -buildvcs=false -o wasm/dist/soroauth.wasm      ./cmd/soroauthwasm
GOOS=wasip1 GOARCH=wasm go build -trimpath -buildvcs=false -o wasm/dist/soroauth.wasi.wasm ./cmd/soroauthwasi
```

### What makes the wasm bytes reproducible

| Source                   | Why it is non-deterministic                          | How it is neutralised                                                                                                              |
| ------------------------ | ---------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Absolute build paths     | Go records the directory it was built in             | `-trimpath`                                                                                                                        |
| VCS stamping             | Go embeds the revision and a dirty bit by default    | `-buildvcs=false`                                                                                                                  |
| `wasm_exec.js`           | It is copied from the toolchain, and changes with it | It is copied, never committed; the digest records which shim belongs to the artifact                                               |
| Go toolchain             | The compiler version is embedded in the module       | The build, the release job and the verifier all install the version `go.mod` names; a different patch release legitimately differs |
| Module contents          | A floating dependency could change between builds    | `go.sum` pins every module                                                                                                         |
| Build ID                 | Derived from the inputs, now fixed                   | Left to Go; with the inputs fixed it is fixed                                                                                      |
| Build timestamp / locale | Nothing in the build reads the clock or the locale   | Not read. There is no timestamp to neutralise                                                                                      |

The `reproduce-wasm` job in
[`.github/workflows/reproducible.yml`](../.github/workflows/reproducible.yml)
runs on a published release, weekly, and on demand. It rebuilds from the tag
with the script and diffs the result against the published
`soroauth-wasm-checksums.txt`, so the check is against the artifact that was
actually released rather than a local build.

## The container image

The release also publishes `soroauth-image-digest.txt`, the digest of the
multi-arch image it attested and signed. Its rebuild command is
[`scripts/reproduce-image.sh`](../scripts/reproduce-image.sh):

```sh
scripts/reproduce-image.sh v0.5.0 sha256:<digest> reproduced-image
```

Container images are not claimed byte-identical here. A rebuild can produce a
different manifest digest because the base image tag moved or layer metadata
changed, and pretending otherwise would make the check either brittle or
vacuous. Instead the script rebuilds the image from `git archive` of the tag,
pulls the published image by the exact digest named in the release asset, and
compares:

- the image configuration: entrypoint, command, user and working directory;
- the bytes of `/usr/local/bin/soroauth` and `/usr/local/bin/soroauth-server`.

A difference in any of those fails and names the image configuration or binary
that differed. A match establishes content equivalence between the tagged source
and the published image; it does **not** establish that the manifest digest
would reproduce bit-for-bit, because the comparison is by content rather than by
digest. The `reproduce-image` job in
[`reproducible.yml`](../.github/workflows/reproducible.yml) runs this check on
release publication, weekly on the schedule, and on demand.

## What this does not cover

- **Exact container manifest digest reproduction.** The image content is checked
  as described above, but layers, timestamps and the base image digest are not
  claimed deterministic. A base image change that does not alter the shipped
  binaries or configuration does not fail the content check, and is not claimed
  to be covered by it.
