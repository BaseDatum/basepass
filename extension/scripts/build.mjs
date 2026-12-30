// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * BasePass MV3 Cross-Browser Extension Build Script.
 *
 * Produces ready-to-load MV3 extension directories:
 *   - extension/dist/chrome/
 *   - extension/dist/firefox/
 *   - extension/dist/edge/
 *   - extension/dist/safari/
 *
 * Bundler resolution (Wave 4 Contract Section 8 & Section 12.4):
 *   1. Uses `esbuild` when installed in `node_modules`.
 *   2. Falls back transparently to `bun build` when `esbuild` is absent.
 *
 * Security invariants enforced at build time:
 *   - Never modifies `extension/tokens/basepass.css` (copied read-only).
 *   - Checks total gzipped bundle size per browser target against the
 *     `< 1.5 MiB` Paired Mode budget (Wave 4 Ruling #2).
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const EXT_ROOT = path.resolve(__dirname, "..");
const DIST_ROOT = path.join(EXT_ROOT, "dist");

const ALL_TARGETS = ["chrome", "firefox", "edge", "safari"];
const PAIRED_MODE_GZIP_BUDGET_BYTES = 1_572_864; // 1.5 MiB

const ENTRYPOINTS = [
  {
    name: "background",
    entry: path.join(EXT_ROOT, "src/background/index.ts"),
    outFile: "background.js",
    format: "esm",
  },
  {
    name: "content",
    entry: path.join(EXT_ROOT, "src/content/index.ts"),
    outFile: "content.js",
    format: "iife",
  },
  {
    name: "passkey_hook",
    entry: path.join(EXT_ROOT, "src/content/passkey_hook.ts"),
    outFile: "passkey_hook.js",
    format: "iife",
  },
  {
    name: "popup",
    entry: path.join(EXT_ROOT, "src/popup/index.ts"),
    outFile: "popup.js",
    format: "esm",
  },
];

/**
 * Parse `--target=<browser>` CLI flag if supplied.
 * @returns {string[]}
 */
function parseTargets() {
  const arg = process.argv.find((value) => value.startsWith("--target="));
  if (!arg) {
    return [...ALL_TARGETS];
  }
  const target = arg.slice("--target=".length).trim().toLowerCase();
  if (!ALL_TARGETS.includes(target)) {
    throw new Error(
      `Unsupported build target "${target}". Expected one of: ${ALL_TARGETS.join(", ")}`,
    );
  }
  return [target];
}

/**
 * Attempt to dynamically load `esbuild` from local dependencies.
 * @returns {Promise<typeof import("esbuild") | null>}
 */
async function tryLoadEsbuild() {
  try {
    const mod = await import("esbuild");
    return mod;
  } catch {
    return null;
  }
}

/**
 * Verify that `bun` is executable on PATH for fallback bundling.
 * @returns {boolean}
 */
function isBunAvailable() {
  const probe = spawnSync("bun", ["--version"], { stdio: "ignore" });
  return probe.status === 0;
}

/**
 * Bundle one entrypoint using `esbuild`.
 * @param {any} esbuild
 * @param {{ entry: string; outFile: string; format: string }} spec
 * @param {string} outDir
 */
async function bundleWithEsbuild(esbuild, spec, outDir) {
  await esbuild.build({
    entryPoints: [spec.entry],
    outfile: path.join(outDir, spec.outFile),
    bundle: true,
    minify: true,
    sourcemap: false,
    format: spec.format,
    target: ["es2022"],
    platform: "browser",
    charset: "utf8",
    legalComments: "none",
    define: {
      "process.env.NODE_ENV": '"production"',
    },
  });
}

/**
 * Bundle one entrypoint using `bun build` fallback.
 * @param {{ entry: string; outFile: string; format: string }} spec
 * @param {string} outDir
 */
function bundleWithBun(spec, outDir) {
  const args = [
    "build",
    spec.entry,
    "--outfile",
    path.join(outDir, spec.outFile),
    "--target",
    "browser",
    "--format",
    spec.format,
    "--minify",
  ];
  const result = spawnSync("bun", args, {
    cwd: EXT_ROOT,
    encoding: "utf8",
  });
  if (result.status !== 0) {
    throw new Error(
      `bun build failed for ${spec.entry}: ${result.stderr || result.stdout || "unknown error"}`,
    );
  }
}

/**
 * Copy static extension assets (manifest, popup HTML/CSS, read-only tokens, icon, optional WASM)
 * into the target bundle directory.
 * @param {string} target
 * @param {string} outDir
 */
function copyStaticAssets(target, outDir) {
  const manifestSrc = path.join(EXT_ROOT, "manifests", `${target}.manifest.json`);
  const manifestRaw = fs.readFileSync(manifestSrc, "utf8");
  // Validate JSON before emitting manifest.json.
  JSON.parse(manifestRaw);
  fs.writeFileSync(path.join(outDir, "manifest.json"), manifestRaw, "utf8");

  fs.copyFileSync(
    path.join(EXT_ROOT, "src/popup/popup.html"),
    path.join(outDir, "popup.html"),
  );
  fs.copyFileSync(
    path.join(EXT_ROOT, "src/popup/popup.css"),
    path.join(outDir, "popup.css"),
  );

  // Copy read-only generated design tokens without modifying the source file.
  const tokensDir = path.join(outDir, "tokens");
  fs.mkdirSync(tokensDir, { recursive: true });
  fs.copyFileSync(
    path.join(EXT_ROOT, "tokens/basepass.css"),
    path.join(tokensDir, "basepass.css"),
  );

  const iconsDir = path.join(outDir, "icons");
  fs.mkdirSync(iconsDir, { recursive: true });
  const assetsDir = path.join(EXT_ROOT, "src/assets");
  for (const entry of fs.readdirSync(assetsDir, { withFileTypes: true })) {
    if (entry.isFile() && /\.(svg|png)$/i.test(entry.name)) {
      fs.copyFileSync(
        path.join(assetsDir, entry.name),
        path.join(iconsDir, entry.name),
      );
    }
  }

  // Copy prebuilt Paired Mode `basepass-wasm` artifacts when present under extension/wasm/.
  const wasmSrcDir = path.join(EXT_ROOT, "wasm");
  if (fs.existsSync(wasmSrcDir) && fs.statSync(wasmSrcDir).isDirectory()) {
    const wasmOutDir = path.join(outDir, "wasm");
    fs.mkdirSync(wasmOutDir, { recursive: true });
    for (const fileName of ["basepass_wasm.js", "basepass_wasm_bg.wasm"]) {
      const candidate = path.join(wasmSrcDir, fileName);
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        fs.copyFileSync(candidate, path.join(wasmOutDir, fileName));
      }
    }
  }
}

/**
 * Recursively collect all files under `dir`.
 * @param {string} dir
 * @returns {string[]}
 */
function walkFiles(dir) {
  /** @type {string[]} */
  const files = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...walkFiles(full));
    } else if (entry.isFile()) {
      files.push(full);
    }
  }
  return files;
}

/**
 * Measure total raw and gzipped bytes of a built extension target directory.
 * @param {string} outDir
 */
function measureBundle(outDir) {
  let rawBytes = 0;
  let gzipBytes = 0;
  for (const file of walkFiles(outDir)) {
    const content = fs.readFileSync(file);
    rawBytes += content.byteLength;
    gzipBytes += gzipSync(content, { level: 9 }).byteLength;
  }
  return { rawBytes, gzipBytes };
}

async function main() {
  const targets = parseTargets();
  const esbuild = await tryLoadEsbuild();
  const useEsbuild = esbuild !== null;

  if (!useEsbuild && !isBunAvailable()) {
    throw new Error(
      "Neither `esbuild` (node_modules) nor `bun` (PATH) is available to bundle extension/. Run `pnpm install` or install Bun.",
    );
  }

  const bundlerName = useEsbuild ? "esbuild" : "bun build";
  console.log(`[basepass-extension] Bundling targets (${targets.join(", ")}) via ${bundlerName}`);

  for (const target of targets) {
    const outDir = path.join(DIST_ROOT, target);
    fs.rmSync(outDir, { recursive: true, force: true });
    fs.mkdirSync(outDir, { recursive: true });

    for (const spec of ENTRYPOINTS) {
      if (useEsbuild) {
        await bundleWithEsbuild(esbuild, spec, outDir);
      } else {
        bundleWithBun(spec, outDir);
      }
    }

    copyStaticAssets(target, outDir);
    const { rawBytes, gzipBytes } = measureBundle(outDir);
    const gzipKiB = (gzipBytes / 1024).toFixed(1);
    const rawKiB = (rawBytes / 1024).toFixed(1);
    console.log(
      `[basepass-extension] Built dist/${target}/ (${rawKiB} KiB raw, ${gzipKiB} KiB gzipped)`,
    );

    if (gzipBytes > PAIRED_MODE_GZIP_BUDGET_BYTES) {
      throw new Error(
        `Bundle dist/${target}/ exceeded 1.5 MiB Paired Mode gzipped budget (${gzipBytes} > ${PAIRED_MODE_GZIP_BUDGET_BYTES} bytes)`,
      );
    }
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
