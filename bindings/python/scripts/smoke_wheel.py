"""Install the wheel at --wheel, replay vectors, and run tests against it.

The release workflow runs this in a clean virtual environment to catch:

  1. A package manifest that omits the native library or package files.
  2. An installed wheel that emits different bytes than the Go library.
  3. Binding tests that accidentally import from the source checkout.

Exceptions bubble up; successful installation alone is not a pass.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import zipfile
from typing import Any


def install_wheel(wheel: pathlib.Path) -> None:
    subprocess.check_call(
        [sys.executable, "-m", "pip", "install", "--no-deps", "--force-reinstall", str(wheel)]
    )


def install_runtime_deps() -> None:
    # The wheel declares cffi; a clean venv has no cffi yet.
    subprocess.check_call([sys.executable, "-m", "pip", "install", "cffi>=1.15.0"])


def expected_native_library() -> str:
    if sys.platform == "darwin":
        return "libsoroauth.dylib"
    if sys.platform.startswith("linux"):
        return "libsoroauth.so"
    raise SystemExit(f"unsupported wheel-smoke platform: {sys.platform}")


def validate_wheel(wheel: pathlib.Path) -> None:
    expected = f"soroauth/lib/{expected_native_library()}"
    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
    if "soroauth/__init__.py" not in names:
        raise ValueError("wheel package manifest omitted soroauth/__init__.py")
    if expected not in names:
        raise ValueError(f"wheel package manifest omitted the platform native library {expected}")


def assert_broken_manifest_rejected(wheel: pathlib.Path) -> None:
    expected = f"soroauth/lib/{expected_native_library()}"
    with tempfile.TemporaryDirectory(prefix="soroauth-broken-wheel-") as directory:
        broken = pathlib.Path(directory) / wheel.name
        with zipfile.ZipFile(wheel, "r") as source, zipfile.ZipFile(broken, "w") as target:
            for item in source.infolist():
                if item.filename != expected:
                    target.writestr(item, source.read(item.filename))
        try:
            validate_wheel(broken)
        except ValueError as error:
            print(f"negative control: rejected wheel missing native library: {error}")
        else:
            raise SystemExit("wheel smoke accepted a deliberately broken package manifest")


def assert_imported_from_install() -> None:
    import soroauth  # type: ignore[import-not-found]

    installed = pathlib.Path(soroauth.__file__).resolve()
    source_package = pathlib.Path(__file__).resolve().parents[1] / "soroauth"
    if installed == source_package or source_package in installed.parents:
        raise SystemExit(f"tests imported the source tree instead of the installed wheel: {installed}")

    distribution = importlib.metadata.distribution("soroauth")
    expected_library = pathlib.Path(distribution.locate_file("soroauth/lib")) / expected_native_library()
    if not expected_library.is_file():
        raise SystemExit(f"installed wheel is missing its native library: {expected_library}")


def run_installed_tests(vectors_dir: pathlib.Path) -> None:
    tests_dir = pathlib.Path(__file__).resolve().parents[1] / "tests"
    environment = os.environ.copy()
    environment["SOROAUTH_TEST_VECTORS"] = str(vectors_dir.resolve())
    environment.pop("PYTHONPATH", None)
    with tempfile.TemporaryDirectory(prefix="soroauth-wheel-tests-") as working_directory:
        subprocess.check_call(
            [
                sys.executable,
                "-m",
                "unittest",
                "discover",
                "-s",
                str(tests_dir),
                "-p",
                "test_*.py",
                "-v",
            ],
            cwd=working_directory,
            env=environment,
        )


def load_vectors(vectors_dir: pathlib.Path) -> list[tuple[str, dict[str, Any]]]:
    out: list[tuple[str, dict[str, Any]]] = []
    for path in sorted(vectors_dir.glob("*.json")):
        with path.open(encoding="utf-8") as fh:
            out.append((path.name, json.load(fh)))
    if not out:
        raise SystemExit(f"no vectors in {vectors_dir}")
    return out


def replay(vectors: list[tuple[str, dict[str, Any]]]) -> None:
    # Import late so the import happens against the installed wheel, not
    # a dev checkout on sys.path.
    import soroauth  # type: ignore[import-not-found]

    ver = soroauth.version()
    print(f"loaded soroauth ABI {ver}")

    ran_preimage = 0
    ran_authorize = 0
    for name, v in vectors:
        if not v.get("preimage_xdr"):
            # Source-account vectors have no preimage path; just prove
            # inspect returns the right shape for them.
            info = soroauth.inspect(v["unsigned_entry_xdr"])
            if info.get("credential_type") != "source_account":
                raise SystemExit(
                    f"{name}: inspect credential_type was {info.get('credential_type')!r}"
                )
            continue

        pre = soroauth.preimage(
            v["unsigned_entry_xdr"], v["valid_until_ledger"], v["network_passphrase"]
        )
        if pre.preimage_xdr != v["preimage_xdr"]:
            raise SystemExit(f"{name}: preimage drift")
        if pre.payload_hex != v["payload_hex"]:
            raise SystemExit(f"{name}: payload drift")
        ran_preimage += 1

        steps = v.get("steps") or []
        has_multisig = any(s.get("multisig") for s in steps)
        if (
            not v.get("signed_entry_xdr")
            or len(steps) != 1
            or has_multisig
        ):
            # Single-step single-key replay is what the C ABI call
            # authorize_with_seed exposes; multi-step and multisig vectors
            # are proved by the Go suite and cover a different path.
            continue

        step = steps[0]
        seed = hashlib.sha256(step["signer_label"].encode()).digest().hex()
        signed = soroauth.authorize_with_seed(
            v["unsigned_entry_xdr"],
            v["valid_until_ledger"],
            v["network_passphrase"],
            seed,
            step.get("for_address"),
        )
        if signed.entry_b64 != v["signed_entry_xdr"]:
            raise SystemExit(f"{name}: signed entry drift")
        ran_authorize += 1

    print(f"preimage/payload byte-equal: {ran_preimage}")
    print(f"authorize_with_seed byte-equal: {ran_authorize}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--wheel", type=pathlib.Path, help="wheel to install (optional)")
    ap.add_argument(
        "--negative-control-only",
        action="store_true",
        help="prove that a wheel missing its native library is rejected",
    )
    ap.add_argument(
        "--vectors",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parents[3] / "testdata" / "vectors",
    )
    args = ap.parse_args()

    if args.wheel is not None:
        validate_wheel(args.wheel)
    if args.negative_control_only:
        if args.wheel is None:
            ap.error("--negative-control-only requires --wheel")
        assert_broken_manifest_rejected(args.wheel)
        return 0

    install_runtime_deps()
    if args.wheel is not None:
        install_wheel(args.wheel)

    assert_imported_from_install()
    vectors = load_vectors(args.vectors)
    replay(vectors)
    run_installed_tests(args.vectors)
    print("smoke: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
