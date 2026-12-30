// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Compile `crates/cipharx-wasm` into `extension/wasm/` via `wasm-pack` (`--target web`).
 *
 * Defaults to Paired Mode (zero `standalone-sync` weight, `< 1.5 MiB` gzipped budget).
 * Pass `--standalone` to enable `--features standalone-sync` for opt-in browser OPFS
 * Standalone Mode over `privatebase-wasm`.
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const EXT_ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");
const CRATE_DIR = path.join(REPO_ROOT, "crates/cipharx-wasm");
const OUT_DIR = path.join(EXT_ROOT, "wasm");

function main() {
  const probe = spawnSync("wasm-pack", ["--version"], { stdio: "ignore" });
  if (probe.status !== 0) {
    throw new Error(
      "wasm-pack is not installed on PATH. Install with `cargo install wasm-pack` before running `build:wasm`.",
    );
  }

  fs.mkdirSync(OUT_DIR, { recursive: true });

  const standalone = process.argv.includes("--standalone");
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
  if (standalone) {
    args.push("--", "--features", "standalone-sync");
  }

  const env = {
    ...process.env,
    CARGO_BUILD_JOBS: process.env.CARGO_BUILD_JOBS ?? "4",
  };

  console.log(
    `[cipharx-extension] Running wasm-pack (${standalone ? "standalone-sync" : "paired"}) ${args.join(" ")}`,
  );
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
