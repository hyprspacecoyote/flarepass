// Minimal Node built-in ambient types for Vitest Node-side differential oracle tests
// (keeps extension/package.json dependency-free while passing strict `tsc --noEmit`).

declare module "node:child_process" {
  export interface WritableStreamLike {
    write(chunk: string): boolean;
    end(): void;
  }
  export interface ReadableStreamLike {
    on(event: "data", cb: (chunk: Buffer) => void): void;
  }
  export interface ChildProcessWithoutNullStreams {
    stdin: WritableStreamLike;
    stdout: ReadableStreamLike;
    stderr: ReadableStreamLike;
    on(event: "exit", cb: (code: number | null) => void): void;
    once(event: "exit", cb: (code: number | null) => void): void;
    kill(signal?: string): boolean;
  }
  export interface SpawnSyncResult {
    status: number | null;
    stdout: string;
    stderr: string;
  }
  export function spawn(
    command: string,
    args: string[],
    options: { stdio: [string, string, string] },
  ): ChildProcessWithoutNullStreams;
  export function spawnSync(
    command: string,
    args: string[],
    options: { cwd?: string; encoding: "utf8" },
  ): SpawnSyncResult;
}

declare module "node:fs" {
  const fs: {
    existsSync(p: string): boolean;
  };
  export default fs;
}

declare module "node:path" {
  const path: {
    dirname(p: string): string;
    join(...paths: string[]): string;
    resolve(...paths: string[]): string;
  };
  export default path;
}

declare module "node:url" {
  export function fileURLToPath(url: string): string;
}

interface Buffer extends Uint8Array {
  toString(encoding?: string): string;
  indexOf(byte: number): number;
  subarray(start?: number, end?: number): Buffer;
}

declare var Buffer: {
  alloc(size: number): Buffer;
  concat(list: readonly Uint8Array[]): Buffer;
};

declare var process: {
  env: Record<string, string | undefined>;
};
