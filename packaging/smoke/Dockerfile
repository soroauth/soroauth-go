# syntax=docker/dockerfile:1

# One image with the runtimes every binding's consumer smoke test needs. It
# holds toolchains only: no binding source and no binding dependency is baked
# in, so each smoke test still has to declare and fetch what it really needs.
#
# Every base is pinned by digest. smoke_test.go checks that, and that the tags
# agree with go.mod, rust-toolchain.toml, pom.xml and package.json.
#
# Build and run from the repository root:
#   docker build -t soroauth-binding-smoke packaging/smoke
#   docker run --rm -v "$PWD:/src:ro" soroauth-binding-smoke

FROM node:22-bookworm@sha256:78986d44d38eda7b1824a770632130453fdaab178657be1f7e61b6de5d70f8ad AS node
FROM eclipse-temurin:22-jdk@sha256:bafcdba57d6f0435f9834063101b64af8db6c16e5c415a9fa6ddaa9175537905 AS jdk
FROM maven:3.9-eclipse-temurin-22@sha256:7cf82f62915056ec2641aec64e14eac5bcb7d718aa8a3121ad75121486fc213a AS maven
FROM rust:1.93.0-bookworm@sha256:d0a4aa3ca2e1088ac0c81690914a0d810f2eee188197034edf366ed010a2b382 AS rust

# The Go image carries gcc, g++ and make, which cgo and node-gyp need.
FROM golang:1.26.3-bookworm@sha256:386d475a660466863d9f8c766fec64d7fdad3edac2c6a05020c09534d71edb4b

# Python comes from Debian bookworm (3.11), above the binding's 3.9 floor.
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-venv python3-dev libffi-dev \
    && rm -rf /var/lib/apt/lists/*

COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm

COPY --from=jdk /opt/java/openjdk /opt/java/openjdk
COPY --from=maven /usr/share/maven /usr/share/maven

COPY --from=rust /usr/local/cargo /usr/local/cargo
COPY --from=rust /usr/local/rustup /usr/local/rustup

ENV JAVA_HOME=/opt/java/openjdk \
    CARGO_HOME=/usr/local/cargo \
    RUSTUP_HOME=/usr/local/rustup \
    RUSTUP_TOOLCHAIN=1.93.0 \
    GOTOOLCHAIN=local \
    PATH=/opt/java/openjdk/bin:/usr/share/maven/bin:/usr/local/cargo/bin:$PATH

ENTRYPOINT ["bash", "/src/packaging/smoke/run.sh"]
