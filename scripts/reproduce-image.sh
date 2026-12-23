#!/usr/bin/env bash
#
# Rebuild the released container image from a git ref and compare its content
# with the published image digest.
#
# Container images are rarely byte-reproducible across rebuilds: the base image
# tag can move, and layer metadata is outside the Dockerfile's control. This
# script therefore does not claim that the rebuilt manifest digest equals the
# published digest. It rebuilds the image from an archive of the tag, pulls the
# published image by its exact digest, and compares the parts a user actually
# executes: the image configuration (entrypoint, command, user, working
# directory) and the bytes of /usr/local/bin/soroauth and
# /usr/local/bin/soroauth-server. Any difference fails and names the image part
# that differed.
#
# Usage:
#
#	scripts/reproduce-image.sh <git-ref> <published-digest> [outdir]
#
# <published-digest> is the sha256:... value from the release's
# soroauth-image-digest.txt asset. [outdir] defaults to ./reproduced-image.
# SOROAUTH_IMAGE overrides the image repository and SOROAUTH_IMAGE_PLATFORM
# overrides the single platform compared (default linux/amd64).
#
# Exit status: 0 when the rebuilt image content matches, 1 on any mismatch or
# usage/build error.
set -euo pipefail

usage() {
	echo "usage: $(basename "$0") <git-ref> <sha256:digest> [outdir]" >&2
	exit 1
}

[ "$#" -ge 2 ] || usage
ref="$1"
published_digest="$2"
out="${3:-$(pwd)/reproduced-image}"

if [[ ! "$published_digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
	echo "reproduce-image: published digest must be sha256:<64 lowercase hex>, got '${published_digest}'" >&2
	exit 1
fi

image="${SOROAUTH_IMAGE:-ghcr.io/soroauth/soroauth-go}"
platform="${SOROAUTH_IMAGE_PLATFORM:-linux/amd64}"

if ! command -v docker >/dev/null 2>&1; then
	echo "reproduce-image: docker is required" >&2
	exit 1
fi

cd "$(git rev-parse --show-toplevel)"
commit="$(git rev-parse --verify "$ref^{commit}")"

work="$(mktemp -d)"
containers=()
cleanup() {
	for container in "${containers[@]:-}"; do
		[ -n "$container" ] && docker rm -f "$container" >/dev/null 2>&1 || true
	done
	rm -rf "$work"
}
trap cleanup EXIT

# Build from an archive of the commit, not the caller's working tree, so a
# dirty checkout cannot influence the comparison.
git archive "$commit" | tar -x -C "$work"

repro_tag="soroauth-reproduced:$(git rev-parse --short "$commit")"
echo "rebuilding container image for $(git describe --tags --always "$commit")" >&2
docker build --platform "$platform" --label "org.opencontainers.image.revision=${commit}" -t "$repro_tag" "$work" >&2
docker pull --platform "$platform" "${image}@${published_digest}" >&2

config_format='{{json .Config.Entrypoint}}|{{json .Config.Cmd}}|{{json .Config.User}}|{{json .Config.WorkingDir}}'
published_config="$(docker image inspect --format "$config_format" "${image}@${published_digest}")"
rebuilt_config="$(docker image inspect --format "$config_format" "$repro_tag")"
if [ "$published_config" != "$rebuilt_config" ]; then
	echo >&2
	echo "reproduce-image: the rebuilt container image configuration differs from the published image." >&2
	echo "  published: ${published_config}" >&2
	echo "  rebuilt:   ${rebuilt_config}" >&2
	echo "See docs/reproducibility.md. The difference is in entrypoint, command, user or working directory." >&2
	exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
	checksum() { sha256sum "$1"; }
elif command -v shasum >/dev/null 2>&1; then
	checksum() { shasum -a 256 "$1"; }
else
	echo "reproduce-image: need sha256sum or shasum to compare the image binaries" >&2
	exit 1
fi

mkdir -p "$out"
out="$(cd "$out" && pwd)"
rm -f "$out/image-content-checksums.txt"

extract() {
	local image_ref="$1" path="$2" dest="$3"
	local container
	container="$(docker create --platform "$platform" "$image_ref")"
	containers+=("$container")
	docker cp "$container:$path" "$dest" >/dev/null
}

for binary in soroauth soroauth-server; do
	path="/usr/local/bin/${binary}"
	published_file="${out}/published-${binary}"
	rebuilt_file="${out}/rebuilt-${binary}"
	extract "${image}@${published_digest}" "$path" "$published_file"
	extract "$repro_tag" "$path" "$rebuilt_file"
	published_hash="$(checksum "$published_file")"
	published_hash="${published_hash%% *}"
	rebuilt_hash="$(checksum "$rebuilt_file")"
	rebuilt_hash="${rebuilt_hash%% *}"
	if [ "$published_hash" != "$rebuilt_hash" ]; then
		echo >&2
		echo "reproduce-image: container image ${path} differs from the published image." >&2
		echo "  published: ${published_hash}" >&2
		echo "  rebuilt:   ${rebuilt_hash}" >&2
		echo "See docs/reproducibility.md. A difference means the tag no longer builds the shipped bytes or a base image changed." >&2
		exit 1
	fi
	rm -f "$published_file" "$rebuilt_file"
	printf '%s  %s\n' "$published_hash" "$path" >>"$out/image-content-checksums.txt"
done
sort -k2 -o "$out/image-content-checksums.txt" "$out/image-content-checksums.txt"

cat >"$out/image-reproduction.txt" <<EOF
published_digest: ${published_digest}
platform: ${platform}
compared: image configuration (entrypoint, command, user, working directory) and /usr/local/bin/soroauth plus /usr/local/bin/soroauth-server contents
not_compared: image manifest digest and layer bytes (container rebuilds are compared by content, not claimed byte-identical)
EOF

echo "container image content reproduced from $(git describe --tags --always "$commit") (published digest ${published_digest}; content comparison, not manifest digest equality)"
cat "$out/image-content-checksums.txt"
