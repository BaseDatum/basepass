// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * BasePass Static Send & Request Portal Build Script.
 *
 * Produces self-contained, zero-server static bundles with SHA-384 SRI hashes:
 *   - web/dist/send/
 *   - web/dist/request/
 *
 * Bundler resolution (aligned with extension/scripts/build.mjs):
 *   1. Uses `esbuild` when installed in `node_modules`.
 *   2. Falls back transparently to `bun build` when `esbuild` is absent.
 *
 * Security invariants enforced at build time:
 *   - Never modifies read-only `web/tokens/basepass.css` (copied verbatim).
 *   - Stamps exact `integrity="sha384-..." crossorigin="anonymous"` attributes
 *     into emitted `index.html` for all local CSS and JS assets.
 *   - Emits `BUILD-MANIFEST.json` with SHA-384/SHA-256 digests and required
 *     HTTP response headers (`Content-Security-Policy`, `Referrer-Policy`,
 *     `Cache-Control`, `X-Content-Type-Options`, `X-Robots-Tag`).
 */

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WEB_ROOT = path.resolve(__dirname, "..");
const DIST_ROOT = path.join(WEB_ROOT, "dist");

const ALL_TARGETS = ["send", "request"];

const META_CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' blob: data:; connect-src 'self' https: wss:; font-src 'none'; form-action 'none'; base-uri 'none'";

const RECOMMENDED_HEADERS = {
  "Content-Security-Policy": `${META_CSP}; frame-ancestors 'none'`,
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "X-Robots-Tag": "noindex, nofollow",
};

/**
 * Parse `--target=<send|request>` CLI flag if supplied.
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
 * @returns {Promise<any | null>}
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
 * Compute `sha384-<base64>` Subresource Integrity string for `bytes`.
 * @param {Buffer} bytes
 * @returns {string}
 */
function sriSha384(bytes) {
  return `sha384-${createHash("sha384").update(bytes).digest("base64")}`;
}

/**
 * Compute lowercase hex SHA-256 digest for `bytes`.
 * @param {Buffer} bytes
 * @returns {string}
 */
function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

/**
 * Bundle one portal entrypoint using `esbuild`.
 * @param {any} esbuild
 * @param {string} entryFile
 * @param {string} outFile
 */
async function bundleWithEsbuild(esbuild, entryFile, outFile) {
  await esbuild.build({
    entryPoints: [entryFile],
    outfile: outFile,
    bundle: true,
    minify: true,
    sourcemap: false,
    format: "esm",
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
 * Bundle one portal entrypoint using `bun build` fallback.
 * @param {string} entryFile
 * @param {string} outFile
 */
function bundleWithBun(entryFile, outFile) {
  const result = spawnSync(
    "bun",
    [
      "build",
      entryFile,
      "--outfile",
      outFile,
      "--target",
      "browser",
      "--format",
      "esm",
      "--minify",
    ],
    {
      cwd: WEB_ROOT,
      encoding: "utf8",
    },
  );
  if (result.status !== 0) {
    throw new Error(
      `bun build failed for ${entryFile}: ${result.stderr || result.stdout || "unknown error"}`,
    );
  }
}

/**
 * Stamp `integrity="sha384-..."` onto `<link>` and `<script>` tags referencing local files.
 * @param {string} html
 * @param {Record<string, string>} sriByRelPath
 * @returns {string}
 */
function stampSriIntoHtml(html, sriByRelPath) {
  let stamped = html;
  for (const [relPath, integrity] of Object.entries(sriByRelPath)) {
    const escaped = relPath.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const linkPattern = new RegExp(
      `(<link\\b[^>]*\\bhref=["'](?:\\.\\/)?${escaped}["'][^>]*?)(\\s*\\/?>)`,
      "g",
    );
    stamped = stamped.replace(linkPattern, (_match, prefix, suffix) => {
      const cleaned = prefix
        .replace(/\s+integrity=["'][^"']*["']/g, "")
        .replace(/\s+crossorigin(?:=["'][^"']*["'])?/g, "");
      return `${cleaned} integrity="${integrity}" crossorigin="anonymous"${suffix}`;
    });

    const scriptPattern = new RegExp(
      `(<script\\b[^>]*\\bsrc=["'](?:\\.\\/)?${escaped}["'][^>]*?)(\\s*>)`,
      "g",
    );
    stamped = stamped.replace(scriptPattern, (_match, prefix, suffix) => {
      const cleaned = prefix
        .replace(/\s+integrity=["'][^"']*["']/g, "")
        .replace(/\s+crossorigin(?:=["'][^"']*["'])?/g, "");
      return `${cleaned} integrity="${integrity}" crossorigin="anonymous"${suffix}`;
    });
  }
  return stamped;
}

/**
 * Recursively collect all files under `dir` sorted lexicographically by relative path.
 * @param {string} rootDir
 * @param {string} currentDir
 * @returns {string[]}
 */
function walkRelativeFiles(rootDir, currentDir = rootDir) {
  /** @type {string[]} */
  const files = [];
  for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
    const full = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      files.push(...walkRelativeFiles(rootDir, full));
    } else if (entry.isFile()) {
      files.push(path.relative(rootDir, full).split(path.sep).join("/"));
    }
  }
  return files.sort();
}

/**
 * Build one static portal target (`send` or `request`).
 * @param {string} target
 * @param {any | null} esbuild
 */
async function buildPortal(target, esbuild) {
  const srcDir = path.join(WEB_ROOT, target);
  const outDir = path.join(DIST_ROOT, target);
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  const entryFile = path.join(srcDir, "index.ts");
  const outJsName = `${target}.js`;
  const outJsPath = path.join(outDir, outJsName);
  if (esbuild) {
    await bundleWithEsbuild(esbuild, entryFile, outJsPath);
  } else {
    bundleWithBun(entryFile, outJsPath);
  }

  // Copy portal stylesheet.
  const cssName = `${target}.css`;
  fs.copyFileSync(path.join(srcDir, cssName), path.join(outDir, cssName));

  // Copy read-only generated design tokens without modifying the source file.
  const tokensOutDir = path.join(outDir, "tokens");
  fs.mkdirSync(tokensOutDir, { recursive: true });
  const tokensDst = path.join(tokensOutDir, "basepass.css");
  fs.copyFileSync(path.join(WEB_ROOT, "tokens/basepass.css"), tokensDst);

  // Copy PNG brand assets from `web/branded-viewer/assets/` (never SVG).
  const assetsSrcDir = path.join(WEB_ROOT, "branded-viewer/assets");
  const assetsOutDir = path.join(outDir, "assets");
  fs.mkdirSync(assetsOutDir, { recursive: true });
  for (const pngName of ["logo.png", "logo-dark.png", "favicon.png"]) {
    const srcPng = path.join(assetsSrcDir, pngName);
    if (fs.existsSync(srcPng)) {
      fs.copyFileSync(srcPng, path.join(assetsOutDir, pngName));
    }
  }

  // Copy prebuilt `basepass-wasm` artifacts when present under `web/wasm/`.
  const wasmSrcDir = path.join(WEB_ROOT, "wasm");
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

  // Compute SHA-384 SRI digests for local stylesheets and scripts.
  const sriByRelPath = {
    "tokens/basepass.css": sriSha384(fs.readFileSync(tokensDst)),
    [cssName]: sriSha384(fs.readFileSync(path.join(outDir, cssName))),
    [outJsName]: sriSha384(fs.readFileSync(outJsPath)),
  };

  const srcHtml = fs.readFileSync(path.join(srcDir, "index.html"), "utf8");
  const stampedHtml = stampSriIntoHtml(srcHtml, sriByRelPath);
  fs.writeFileSync(path.join(outDir, "index.html"), stampedHtml, "utf8");

  // Emit deterministic BUILD-MANIFEST.json for offline verification against Private Base's /s/* viewer header contract.
  /** @type {Record<string, { bytes: number; sha256: string; sriSha384: string }>} */
  const files = {};
  for (const relPath of walkRelativeFiles(outDir)) {
    const buf = fs.readFileSync(path.join(outDir, relPath));
    files[relPath] = {
      bytes: buf.byteLength,
      sha256: sha256Hex(buf),
      sriSha384: sriSha384(buf),
    };
  }

  const manifest = {
    schema: 1,
    portal: target,
    app: "BasePass",
    metaCsp: META_CSP,
    recommendedHeaders: RECOMMENDED_HEADERS,
    files,
  };
  fs.writeFileSync(
    path.join(outDir, "BUILD-MANIFEST.json"),
    `${JSON.stringify(manifest, null, 2)}\n`,
    "utf8",
  );

  const totalBytes = Object.values(files).reduce((sum, entry) => sum + entry.bytes, 0);
  console.log(
    `[basepass-web] Built dist/${target}/ (${Object.keys(files).length} files, ${(totalBytes / 1024).toFixed(1)} KiB)`,
  );
}

async function main() {
  const targets = parseTargets();
  const esbuild = await tryLoadEsbuild();
  const useEsbuild = esbuild !== null;

  if (!useEsbuild && !isBunAvailable()) {
    throw new Error(
      "Neither `esbuild` (node_modules) nor `bun` (PATH) is available to bundle web/. Run `pnpm install` or install Bun.",
    );
  }

  const bundlerName = useEsbuild ? "esbuild" : "bun build";
  console.log(`[basepass-web] Bundling portals (${targets.join(", ")}) via ${bundlerName}`);

  for (const target of targets) {
    await buildPortal(target, esbuild);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
