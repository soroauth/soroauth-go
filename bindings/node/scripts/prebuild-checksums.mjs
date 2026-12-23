import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const CHECKSUMS_FILE = "checksums.json";

function expectedFiles(libraryName) {
  return [libraryName, "soroauth.node"].sort();
}

function digest(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function readManifest(directory) {
  const path = join(directory, CHECKSUMS_FILE);
  let manifest;
  try {
    manifest = JSON.parse(readFileSync(path, "utf8"));
  } catch (error) {
    throw new Error(`cannot read ${CHECKSUMS_FILE}: ${error.message}`, {
      cause: error,
    });
  }
  if (
    manifest?.schema_version !== 1 ||
    typeof manifest.files !== "object" ||
    manifest.files === null
  ) {
    throw new Error(`${CHECKSUMS_FILE} has an unsupported format`);
  }
  return manifest.files;
}

export function writeChecksums(directory, libraryName) {
  const files = Object.fromEntries(
    expectedFiles(libraryName).map((name) => [
      name,
      digest(join(directory, name)),
    ]),
  );
  writeFileSync(
    join(directory, CHECKSUMS_FILE),
    `${JSON.stringify({ schema_version: 1, files }, null, 2)}\n`,
  );
}

export function verifyFileChecksum(directory, name) {
  const files = readManifest(directory);
  const expected = files[name];
  if (typeof expected !== "string" || !/^[0-9a-f]{64}$/.test(expected)) {
    throw new Error(`${CHECKSUMS_FILE} has no valid SHA-256 for ${name}`);
  }
  const actual = digest(join(directory, name));
  if (actual !== expected) {
    throw new Error(`SHA-256 mismatch for ${name}`);
  }
}

export function verifyChecksums(directory, libraryName) {
  const files = readManifest(directory);
  const expected = expectedFiles(libraryName);
  const recorded = Object.keys(files).sort();
  if (
    recorded.length !== expected.length ||
    recorded.some((name, index) => name !== expected[index])
  ) {
    throw new Error(
      `${CHECKSUMS_FILE} does not list exactly ${expected.join(" and ")}`,
    );
  }
  for (const name of expected) verifyFileChecksum(directory, name);
}
