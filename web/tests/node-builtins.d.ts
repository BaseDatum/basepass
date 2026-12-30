// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Minimal ambient declarations for Node built-in modules used in `web/tests/*.test.ts`.
 * Enables zero-dependency `tsc --noEmit -p web/tsconfig.json` even when `@types/node`
 * is not installed.
 */

declare module "node:test" {
  export function describe(name: string, fn: () => void | Promise<void>): void;
  export function it(name: string, fn: () => void | Promise<void>): void;
  export function test(name: string, fn: () => void | Promise<void>): void;
}

declare module "node:assert/strict" {
  interface StrictAssert {
    ok(value: unknown, message?: string): void;
    equal<T>(actual: unknown, expected: T, message?: string): void;
    notEqual(actual: unknown, expected: unknown, message?: string): void;
    deepEqual<T>(actual: unknown, expected: T, message?: string): void;
    match(value: string, regExp: RegExp, message?: string): void;
    doesNotMatch(value: string, regExp: RegExp, message?: string): void;
    throws(fn: () => unknown, error?: RegExp | ((err: unknown) => boolean), message?: string): void;
    rejects(
      asyncFn: Promise<unknown> | (() => Promise<unknown>),
      error?: RegExp | ((err: unknown) => boolean),
      message?: string,
    ): Promise<void>;
    fail(message?: string): never;
  }

  const assert: StrictAssert;
  export default assert;
}

declare module "node:fs" {
  export interface Dirent {
    readonly name: string;
    isDirectory(): boolean;
    isFile(): boolean;
  }
  export function existsSync(path: string): boolean;
  export function readFileSync(path: string, encoding: "utf8"): string;
  export function readFileSync(path: string): Uint8Array;
  export function readdirSync(path: string, options: { withFileTypes: true }): Dirent[];
  const fs: {
    existsSync: typeof existsSync;
    readFileSync: typeof readFileSync;
    readdirSync: typeof readdirSync;
  };
  export default fs;
}

declare module "node:path" {
  export function dirname(p: string): string;
  export function resolve(...paths: string[]): string;
  export function join(...paths: string[]): string;
  const path: {
    dirname: typeof dirname;
    resolve: typeof resolve;
    join: typeof join;
  };
  export default path;
}

declare module "node:url" {
  export function fileURLToPath(url: string | URL): string;
}
