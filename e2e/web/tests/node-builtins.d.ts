// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Minimal ambient declarations for Node built-in modules used by `e2e/web/tests/*.test.ts`
 * and `e2e/web/fixtures/*.ts`.
 *
 * Allows zero-install `tsc --noEmit -p e2e/web/tsconfig.json` even when `@types/node`
 * is not present in `node_modules`.
 */

declare const process: {
  readonly env: Record<string, string | undefined>;
  readonly argv: readonly string[];
  cwd(): string;
};

declare class Buffer extends Uint8Array {
  static from(input: string, encoding?: "utf8" | "utf-8" | "base64" | "base64url" | "hex"): Buffer;
  static from(input: ArrayBufferView | ArrayBuffer | readonly number[]): Buffer;
  static concat(list: readonly Uint8Array[], totalLength?: number): Buffer;
  static alloc(size: number, fill?: number): Buffer;
  toString(encoding?: "utf8" | "utf-8" | "base64" | "base64url" | "hex"): string;
}

declare module "node:test" {
  export function describe(name: string, fn: () => void | Promise<void>): void;
  export function it(name: string, fn: () => void | Promise<void>): void;
  export function test(name: string, fn: () => void | Promise<void>): void;
}

declare module "node:assert/strict" {
  interface StrictAssert {
    ok(value: unknown, message?: string): asserts value;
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
  export interface Stats {
    readonly size: number;
    isDirectory(): boolean;
    isFile(): boolean;
  }
  export function existsSync(path: string): boolean;
  export function statSync(path: string): Stats;
  export function readFileSync(path: string, encoding: "utf8"): string;
  export function readFileSync(path: string): Buffer;
  export function readdirSync(path: string, options: { withFileTypes: true }): Dirent[];
  export function mkdtempSync(prefix: string): string;
  export function rmSync(path: string, options?: { recursive?: boolean; force?: boolean }): void;
  const fs: {
    existsSync: typeof existsSync;
    statSync: typeof statSync;
    readFileSync: typeof readFileSync;
    readdirSync: typeof readdirSync;
    mkdtempSync: typeof mkdtempSync;
    rmSync: typeof rmSync;
  };
  export default fs;
}

declare module "node:os" {
  export function tmpdir(): string;
  const os: {
    tmpdir: typeof tmpdir;
  };
  export default os;
}

declare module "node:path" {
  export function dirname(p: string): string;
  export function resolve(...paths: string[]): string;
  export function join(...paths: string[]): string;
  export function extname(p: string): string;
  export function relative(from: string, to: string): string;
  export const sep: string;
  const path: {
    dirname: typeof dirname;
    resolve: typeof resolve;
    join: typeof join;
    extname: typeof extname;
    relative: typeof relative;
    sep: typeof sep;
  };
  export default path;
}

declare module "node:url" {
  export function fileURLToPath(url: string | URL): string;
}

declare module "node:zlib" {
  export function gzipSync(buf: Uint8Array | string, options?: { level?: number }): Buffer;
}

declare module "node:crypto" {
  export interface Hash {
    update(data: Uint8Array | string): Hash;
    digest(encoding: "base64" | "base64url" | "hex"): string;
    digest(): Buffer;
  }
  export interface CipherGCM {
    setAAD(buffer: Uint8Array): CipherGCM;
    update(data: Uint8Array): Buffer;
    final(): Buffer;
    getAuthTag(): Buffer;
  }
  export interface DecipherGCM {
    setAAD(buffer: Uint8Array): DecipherGCM;
    setAuthTag(buffer: Uint8Array): DecipherGCM;
    update(data: Uint8Array): Buffer;
    final(): Buffer;
  }
  export function createHash(algorithm: string): Hash;
  export function randomBytes(size: number): Buffer;
  export function scryptSync(
    password: string | Uint8Array,
    salt: string | Uint8Array,
    keylen: number,
  ): Buffer;
  export function hkdfSync(
    digest: string,
    ikm: Uint8Array,
    salt: Uint8Array,
    info: Uint8Array,
    keylen: number,
  ): ArrayBuffer;
  export function createCipheriv(
    algorithm: "aes-256-gcm",
    key: Uint8Array,
    iv: Uint8Array,
  ): CipherGCM;
  export function createDecipheriv(
    algorithm: "aes-256-gcm",
    key: Uint8Array,
    iv: Uint8Array,
  ): DecipherGCM;
  export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean;
}

declare module "node:net" {
  export interface AddressInfo {
    readonly address: string;
    readonly family: string;
    readonly port: number;
  }
}

declare module "node:http" {
  import type { AddressInfo } from "node:net";

  export interface IncomingMessage {
    readonly method?: string;
    readonly url?: string;
    readonly headers: Record<string, string | string[] | undefined>;
    on(event: "data", listener: (chunk: Buffer) => void): this;
    on(event: "end", listener: () => void): this;
    on(event: "error", listener: (err: Error) => void): this;
  }

  export interface ServerResponse {
    statusCode: number;
    setHeader(name: string, value: string | number | readonly string[]): void;
    writeHead(statusCode: number, headers?: Record<string, string | number>): this;
    end(chunk?: string | Uint8Array): this;
  }

  export interface Server {
    listen(port: number, hostname: string, listeningListener?: () => void): this;
    close(callback?: (err?: Error) => void): this;
    address(): string | AddressInfo | null;
    on(event: "error", listener: (err: Error) => void): this;
  }

  export function createServer(
    requestListener: (req: IncomingMessage, res: ServerResponse) => void | Promise<void>,
  ): Server;
}
