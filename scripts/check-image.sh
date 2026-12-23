#!/usr/bin/env bash
# Assert the published CLI image's runtime and filesystem properties.
set -euo pipefail

usage() {
	echo "usage: $(basename "$0") --image <name> --platform <linux/amd64|linux/arm64>" >&2
	exit 2
}

image=""
platform=""
while [ "$#" -gt 0 ]; do
	case "$1" in
		--image) image="${2:-}"; shift 2 ;;
		--platform) platform="${2:-}"; shift 2 ;;
		*) usage ;;
	esac
done
[ -n "$image" ] && [ -n "$platform" ] || usage

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
expected="$root/testdata/image/contents.txt"
[ -f "$expected" ] || {
	echo "check-image: missing committed content list $expected" >&2
	exit 1
}

user="$(docker image inspect --format '{{json .Config.User}}' "$image")"
user="${user//\"/}"
case "$user" in
	""|0|0:0|root|root:root)
		echo "check-image: image runs as root (Config.User=${user:-empty})" >&2
		exit 1
		;;
	[0-9]*:*)
		uid="${user%%:*}"
		[ "$uid" -gt 0 ] || { echo "check-image: image UID is not non-root: $user" >&2; exit 1; }
		;;
	[1-9]*)
		uid="${user%%:*}"
		[ "$uid" -gt 0 ] || { echo "check-image: image UID is not non-root: $user" >&2; exit 1; }
		;;
	*)
		echo "check-image: Config.User is not a numeric non-root UID: $user" >&2
		exit 1
		;;
esac
echo "check-image: Config.User=$user"

container="$(docker create --platform "$platform" "$image")"
cleanup() { docker rm -f "$container" >/dev/null 2>&1 || true; }
trap cleanup EXIT

archive="$(mktemp)"
docker export "$container" >"$archive"

python3 - "$archive" "$expected" <<'PY'
import pathlib
import sys
import tarfile

archive, expected_path = sys.argv[1:]

shells = {
    "/bin/sh", "/bin/bash", "/bin/dash", "/bin/ash",
    "/usr/bin/sh", "/usr/bin/bash", "/usr/bin/dash", "/usr/bin/ash",
}
package_managers = {
    "/sbin/apk", "/bin/apk", "/usr/bin/apk",
    "/usr/bin/apt", "/usr/bin/apt-get", "/usr/bin/dpkg",
    "/bin/dnf", "/usr/bin/dnf", "/usr/bin/microdnf",
    "/bin/rpm", "/usr/bin/rpm", "/bin/yum", "/usr/bin/yum",
    "/bin/zypper", "/usr/bin/zypper",
}

with tarfile.open(archive, "r:*") as tf:
    members = tf.getmembers()
    names = {"/" + member.name.lstrip("/") for member in members}
    regular = {
        "/" + member.name.lstrip("/")
        for member in members
        if member.isfile()
    }
    executable_dirs = (
        "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/",
        "/usr/local/bin/", "/usr/local/sbin/",
    )
    enumerated_executables = sorted(
        name for name in regular
        if name.startswith(executable_dirs)
    )

for forbidden in sorted(shells & names):
    raise SystemExit(f"check-image: forbidden shell present: {forbidden}")
for forbidden in sorted(package_managers & names):
    raise SystemExit(f"check-image: forbidden package manager present: {forbidden}")

expected = []
for line in pathlib.Path(expected_path).read_text(encoding="utf-8").splitlines():
    line = line.strip()
    if line and not line.startswith("#"):
        expected.append(line)
expected.sort()

owned = sorted(
    name for name in enumerated_executables
    if name.startswith("/usr/local/bin/")
)
if owned != expected:
    missing = sorted(set(expected) - set(owned))
    extra = sorted(set(owned) - set(expected))
    detail = []
    if missing:
        detail.append("missing=" + ",".join(missing))
    if extra:
        detail.append("extra=" + ",".join(extra))
    raise SystemExit(
        "check-image: application executable contents differ: " +
        "; ".join(detail)
    )

print("check-image: enumerated application executables:")
for name in owned:
    print("  " + name)
print("check-image: no shell or package manager found")
PY

rm -f "$archive"
trap - EXIT
docker rm -f "$container" >/dev/null
