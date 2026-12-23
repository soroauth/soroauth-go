import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  verifyChecksums,
  writeChecksums,
} from "../scripts/prebuild-checksums.mjs";

test("checksum manifest accepts the intact platform pair and rejects corruption", (t) => {
  const directory = mkdtempSync(join(tmpdir(), "soroauth-prebuild-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  mkdirSync(directory, { recursive: true });

  writeFileSync(join(directory, "libsoroauth.so"), "shared library");
  writeFileSync(join(directory, "soroauth.node"), "node addon");
  writeChecksums(directory, "libsoroauth.so");
  verifyChecksums(directory, "libsoroauth.so");

  writeFileSync(join(directory, "soroauth.node"), "corrupted addon");
  assert.throws(
    () => verifyChecksums(directory, "libsoroauth.so"),
    /SHA-256 mismatch for soroauth\.node/,
  );
});

test("checksum verification rejects a missing manifest", (t) => {
  const directory = mkdtempSync(join(tmpdir(), "soroauth-prebuild-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  assert.throws(
    () => verifyChecksums(directory, "libsoroauth.so"),
    /cannot read checksums\.json/,
  );
});
