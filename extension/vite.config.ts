import { resolve } from "node:path";
import vm from "node:vm";
import { defineConfig, type Plugin } from "vite";

/**
 * Content scripts are classic (non-module) scripts, and every isolated-world script of this
 * extension shares ONE global scope per frame. Wrap each content entry in its own IIFE and
 * verify with V8's classic-script parser (`vm.Script`) that every bundle parses cleanly alone
 * and together in one shared global scope (no module `import`/`export` syntax, no top-level
 * lexical binding collisions).
 */
function isolateContentScripts(): Plugin {
  return {
    name: "flarepass-isolate-content-scripts",
    generateBundle(_opts, bundle) {
      const classicScripts: Array<{ fileName: string; code: string }> = [];
      for (const chunk of Object.values(bundle)) {
        if (chunk.type !== "chunk" || !chunk.isEntry || !chunk.name.startsWith("content-")) continue;
        if (chunk.imports.length > 0 || chunk.dynamicImports.length > 0) {
          throw new Error(`${chunk.fileName} must be self-contained (content scripts cannot import chunks)`);
        }
        chunk.code = `(()=>{${chunk.code.replace(/\bexport\s*\{\s*\};?/g, "")}\n})();\n`;
        // Prove the emitted bundle is valid classic (non-module) JS via V8's parser.
        new vm.Script(chunk.code, { filename: chunk.fileName });
        classicScripts.push({ fileName: chunk.fileName, code: chunk.code });
      }
      if (classicScripts.length > 1) {
        // Prove zero top-level lexical collisions when multiple content scripts share one frame.
        new vm.Script(
          classicScripts.map((s) => s.code).join("\n;\n"),
          { filename: "combined-content-scripts.js" },
        );
      }
    },
  };
}

export default defineConfig({
  plugins: [isolateContentScripts()],
  test: {
    include: ["src/**/*.test.ts"],
    setupFiles: ["src/test-setup.ts"],
  },
  build: {
    outDir: "dist/shared",
    emptyOutDir: true,
    target: "es2022",
    sourcemap: false,
    rollupOptions: {
      input: {
        popup: resolve(__dirname, "src/popup/index.html"),
        confirm: resolve(__dirname, "src/popup/confirm.html"),
        "offscreen-clipboard": resolve(__dirname, "src/offscreen/clipboard.html"),
        background: resolve(__dirname, "src/background/index.ts"),
        "content-autofill": resolve(__dirname, "src/content/autofill.ts"),
        "content-passkey-bridge": resolve(__dirname, "src/content/passkey-bridge.ts"),
        "content-passkey-main": resolve(__dirname, "src/content/passkey-main.ts"),
      },
      output: {
        entryFileNames: "[name].js",
        chunkFileNames: "chunks/[name]-[hash].js",
        assetFileNames: "assets/[name]-[hash][extname]",
      },
    },
  },
});
