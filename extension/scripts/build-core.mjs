// Builds flarepass-core (bindings/wasm) to WebAssembly into src/core-wasm/ (git-ignored).
// Needs the wasm32-unknown-unknown Rust target and wasm-bindgen-cli 0.2.130 (see docs/MANUAL-SETUP.md).
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync } from "node:fs";
import { resolve } from "node:path";

const repo = resolve(import.meta.dirname, "../..");
const out = resolve(repo, "extension/src/core-wasm");
const wasm = resolve(repo, "target/wasm32-unknown-unknown/wasm-release/flarepass_wasm.wasm");
// Prefer rustup's toolchains (which carry the wasm32 target) over a system or Homebrew rustc.
const home = process.env.HOME ?? process.env.USERPROFILE ?? "";
const preferred = [resolve(home, ".cargo/bin"), "/opt/homebrew/opt/rustup/bin", "/usr/local/opt/rustup/bin"].filter(existsSync);
const env = { ...process.env, PATH: [...preferred, process.env.PATH].join(process.platform === "win32" ? ";" : ":") };
const run = (cmd, args) => execFileSync(cmd, args, { cwd: repo, stdio: "inherit", env });

try {
  run("cargo", ["build", "--quiet", "-p", "flarepass-wasm", "--profile", "wasm-release", "--target", "wasm32-unknown-unknown"]);
} catch {
  console.error(
    "\nBuilding the WebAssembly core failed. It needs rustup's wasm32 target:\n" +
      "  rustup target add wasm32-unknown-unknown && cargo install wasm-bindgen-cli --version 0.2.130\n",
  );
  process.exit(1);
}
mkdirSync(out, { recursive: true });
run("wasm-bindgen", ["--target", "web", "--out-dir", out, wasm]);
if (!existsSync(resolve(out, "flarepass_wasm_bg.wasm"))) throw new Error("wasm-bindgen produced no module");
