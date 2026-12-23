#!/bin/sh
# Fail when the schema breaks a client of the previous release.
#
# The baseline is the newest v* tag reachable from HEAD (not counting a tag on
# HEAD itself, so a release build compares against the release before it) whose
# tree has the schema. v0.1.0 predates the gRPC service, so until a release
# ships the proto the baseline is the commit below: the schema as it stood when
# this check was added.
#
# Needs the full history and tags (actions/checkout with fetch-depth: 0).
# Usage: integrations/grpc/breaking.sh [baseline-ref]
set -eu
cd "$(dirname "$0")"

FALLBACK_BASELINE=254e7e08e5275e19e8bb307a3f19a0f814b8c545
proto=integrations/grpc/proto/soroauth.proto
root=$(git rev-parse --show-toplevel)

has_schema() {
	git cat-file -e "$1:$proto" 2>/dev/null
}

baseline=${1:-}
if [ -z "$baseline" ]; then
	head=$(git rev-parse HEAD)
	for tag in $(git tag --merged HEAD --list 'v[0-9]*' --sort=-version:refname); do
		[ "$(git rev-parse "$tag^{commit}")" != "$head" ] || continue
		if has_schema "$tag"; then
			baseline=$tag
		fi
		break
	done
	baseline=${baseline:-$FALLBACK_BASELINE}
fi

if ! has_schema "$baseline"; then
	echo "breaking.sh: baseline $baseline has no $proto (is this a shallow clone?)" >&2
	exit 1
fi

echo "buf breaking against $baseline"
buf breaking --against "$root/.git#ref=$(git rev-parse "$baseline^{commit}"),subdir=integrations/grpc"
