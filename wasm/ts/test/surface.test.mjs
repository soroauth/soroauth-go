// Every export listed in api-surface.json, deprecated ones included, is present
// at runtime, and every deprecated export still works.
//
// "Works" means behaves, so a deprecated entry needs a probe below that calls
// it and asserts on the result. Deprecating something without adding a probe
// fails this file.

import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import * as api from "../dist/index.js";

const PACKAGE = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const DIST = resolve(PACKAGE, "..", "dist");
const WASM = join(DIST, "soroauth.wasm");
const SHIM = join(DIST, "wasm_exec.js");

const surface = JSON.parse(readFileSync(join(PACKAGE, "api-surface.json"), "utf8")).exports;

/** name -> async (core) => void. Add one for every deprecated export. */
const probes = {};

/** unprobed returns the deprecated names that have no probe. */
function unprobed(entries, available) {
  return Object.keys(entries).filter((name) => entries[name].deprecated && !available[name]);
}

const skip =
  existsSync(WASM) && existsSync(SHIM) ? false : "the wasm module is not built; run ./wasm/build.sh";

async function loadCore() {
  const require = createRequire(import.meta.url);
  globalThis.require = require;
  globalThis.fs = require("node:fs");
  globalThis.path = require("node:path");
  (0, eval)(readFileSync(SHIM, "utf8"));
  return api.loadSoroauth({ wasm: readFileSync(WASM), go: globalThis.Go });
}

test("every listed value export exists", () => {
  for (const [name, { kind }] of Object.entries(surface)) {
    if (["function", "class", "const"].includes(kind)) {
      assert.notEqual(api[name], undefined, `${name} is listed but not exported`);
    }
  }
});

test("a deprecated export without a probe is reported", () => {
  const entries = { old: { kind: "method", deprecated: { since: "0.2.0", use: "new" } } };
  assert.deepEqual(unprobed(entries, {}), ["old"]);
  assert.deepEqual(unprobed(entries, { old: () => {} }), []);
});

test("every listed method exists and every deprecated export works", { skip }, async () => {
  const core = await loadCore();
  for (const [name, { kind }] of Object.entries(surface)) {
    if (kind === "method") {
      const method = name.split(".")[1];
      assert.equal(typeof core[method], "function", `${name} is listed but missing`);
    }
  }
  assert.deepEqual(unprobed(surface, probes), [], "deprecated exports need a probe");
  for (const [name, entry] of Object.entries(surface)) {
    if (entry.deprecated) await probes[name](core);
  }
  // The Go program never exits on its own.
  setImmediate(() => process.exit(process.exitCode ?? 0));
});
