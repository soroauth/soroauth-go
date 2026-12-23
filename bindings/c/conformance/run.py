#!/usr/bin/env python3
"""Cross-language conformance runner for the C ABI shared library."""

import ctypes
import hashlib
import json
import sys
from pathlib import Path


def usage() -> int:
    print("usage: run.py <cases.json> [vectors-dir] [libsoroauth.so]", file=sys.stderr)
    return 2


def seed_for_label(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def load_vector(vectors_dir: Path, name: str) -> dict:
    with open(vectors_dir / f"{name}.json", "r", encoding="utf-8") as handle:
        return json.load(handle)


def resolve_inputs(case: dict, vectors_dir: Path) -> dict:
    inputs = {}
    if case.get("vector"):
        vector = load_vector(vectors_dir, case["vector"])
        inputs["entry_xdr_b64"] = vector["unsigned_entry_xdr"]
        inputs["valid_until_ledger"] = vector["valid_until_ledger"]
        inputs["network_passphrase"] = vector["network_passphrase"]
        inputs["preimage_xdr_b64"] = vector["preimage_xdr"]
        steps = vector.get("steps", [])
        if steps:
            inputs["seed_hex"] = seed_for_label(steps[0]["signer_label"])
    inputs.update(case.get("input", {}))
    inputs.update(case.get("override", {}))
    return inputs


def c_string(value: str | None):
    if value is None:
        return None
    return ctypes.c_char_p(value.encode("utf-8"))


def call(lib, name: str, argtypes, args):
    function = getattr(lib, name)
    function.argtypes = argtypes
    function.restype = ctypes.c_void_p
    pointer = function(*args)
    if not pointer:
        return {"ok": False, "kind": "ERROR", "error": f"{name}: returned NULL"}
    try:
        raw = ctypes.string_at(pointer)
        return json.loads(raw.decode("utf-8"))
    finally:
        lib.SoroauthFree(pointer)


def err_row(case_id: str, envelope: dict) -> dict:
    return {
        "id": case_id,
        "ok": False,
        "kind": envelope.get("kind", "ERROR"),
        "error": envelope.get("error", "native call failed"),
    }


def run_case(lib, case: dict, vectors_dir: Path) -> dict:
    case_id = case["id"]
    try:
        inputs = resolve_inputs(case, vectors_dir)
    except Exception as exc:
        return {"id": case_id, "ok": False, "kind": "ERROR", "error": str(exc)}

    op = case["op"]
    try:
        if op == "preimage":
            envelope = call(
                lib,
                "SoroauthPreimage",
                [ctypes.c_char_p, ctypes.c_longlong, ctypes.c_char_p],
                [
                    c_string(inputs["entry_xdr_b64"]),
                    inputs["valid_until_ledger"],
                    c_string(inputs["network_passphrase"]),
                ],
            )
            if not envelope.get("ok"):
                return err_row(case_id, envelope)
            return {
                "id": case_id,
                "ok": True,
                "preimage_xdr": envelope["preimageXdr"],
                "payload_hex": envelope["payloadHex"],
            }
        if op == "payload":
            envelope = call(
                lib,
                "SoroauthPayload",
                [ctypes.c_char_p],
                [c_string(inputs["preimage_xdr_b64"])],
            )
            if not envelope.get("ok"):
                return err_row(case_id, envelope)
            return {"id": case_id, "ok": True, "payload_hex": envelope["payloadHex"]}
        if op == "authorize_with_seed":
            for_address = c_string(inputs.get("for_address") or None)
            envelope = call(
                lib,
                "SoroauthAuthorizeWithSeed",
                [ctypes.c_char_p, ctypes.c_longlong, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p],
                [
                    c_string(inputs["entry_xdr_b64"]),
                    inputs["valid_until_ledger"],
                    c_string(inputs["network_passphrase"]),
                    c_string(inputs["seed_hex"]),
                    for_address,
                ],
            )
            if not envelope.get("ok"):
                return err_row(case_id, envelope)
            return {"id": case_id, "ok": True, "signed_entry_xdr": envelope["entryB64"]}
        return {"id": case_id, "ok": False, "kind": "ERROR", "error": f"unknown op {op}"}
    except Exception as exc:
        return {"id": case_id, "ok": False, "kind": "ERROR", "error": str(exc)}


def main() -> int:
    if len(sys.argv) < 2 or len(sys.argv) > 4:
        return usage()
    cases_path = Path(sys.argv[1])
    vectors_dir = Path(sys.argv[2]) if len(sys.argv) >= 3 else cases_path.parent.parent / "vectors"
    library_path = sys.argv[3] if len(sys.argv) == 4 else "bindings/c/dist/libsoroauth.so"
    try:
        lib = ctypes.CDLL(library_path)
    except OSError as exc:
        print(json.dumps({"id": "_load", "ok": False, "kind": "ERROR", "error": str(exc)}))
        return 1

    lib.SoroauthFree.argtypes = [ctypes.c_void_p]
    lib.SoroauthFree.restype = None

    with open(cases_path, "r", encoding="utf-8") as handle:
        corpus = json.load(handle)
    if corpus.get("schema_version") != 1:
        print("unknown schema_version", file=sys.stderr)
        return 1
    for case in corpus.get("cases", []):
        print(json.dumps(run_case(lib, case, vectors_dir), separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
