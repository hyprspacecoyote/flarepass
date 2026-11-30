import { cpSync, mkdirSync, rmSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const shared = resolve(root, "dist/shared");

for (const target of ["chrome", "firefox"]) {
  const out = resolve(root, `dist/${target}`);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  cpSync(shared, out, { recursive: true });
  cpSync(resolve(root, "icons"), resolve(out, "icons"), { recursive: true });
  cpSync(resolve(root, `manifests/manifest.${target}.json`), resolve(out, "manifest.json"));
}

console.log("Built dist/chrome and dist/firefox MV3 packages.");
