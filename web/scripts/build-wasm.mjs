// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Compile `crates/cipharx-wasm` into `web/wasm/` via `wasm-pack` (`--target web`).
 *
 * Respects `CARGO_BUILD_JOBS` (defaults to `4` on shared hosts) and `CARGO_TARGET_DIR`.
 * Produces `web/wasm/cipharx_wasm.js` and `web/wasm/cipharx_wasm_bg.wasm` consumed by
 * `web/scripts/build.mjs`, `web/send/`, and `web/request/`.
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WEB_ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(WEB_ROOT, "..");
const CRATE_DIR = path.join(REPO_ROOT, "crates/cipharx-wasm");
const OUT_DIR = path.join(WEB_ROOT, "wasm");

function main() {
  const probe = spawnSync("wasm-pack", ["--version"], { stdio: "ignore" });
  if (probe.status !== 0) {
    throw new Error(
      "wasm-pack is not installed on PATH. Install with `cargo install wasm-pack` before running `build:wasm`.",
    );
  }

  fs.mkdirSync(OUT_DIR, { recursive: true });

  const profile = process.argv.includes("--dev") ? "--dev" : "--release";
  const args = [
    "build",
    CRATE_DIR,
    profile,
    "--target",
    "web",
    "--out-dir",
    OUT_DIR,
    "--out-name",
    "cipharx_wasm",
  ];

  const env = {
    ...process.env,
    CARGO_BUILD_JOBS: process.env.CARGO_BUILD_JOBS ?? "4",
  };

  console.log(`[cipharx-web] Running wasm-pack ${args.join(" ")}`);
  const result = spawnSync("wasm-pack", args, {
    cwd: REPO_ROOT,
    env,
    stdio: "inherit",
  });

  if (result.status !== 0) {
    throw new Error(`wasm-pack exited with status ${result.status ?? "unknown"}`);
  }
}

try {
  main();
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
}
