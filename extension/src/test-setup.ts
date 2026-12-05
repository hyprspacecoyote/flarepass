// Loads the WebAssembly core synchronously before any unit test runs.
import fs from "node:fs";
import { initCoreSync } from "./lib/core.js";

initCoreSync(fs.readFileSync(new URL("./core-wasm/flarepass_wasm_bg.wasm", import.meta.url).pathname) as Uint8Array<ArrayBuffer>);
