// `npm run preview:ui`: the desktop UI in a normal browser with a fake backend, for design work and screenshots.
import path from "node:path";
import { defineConfig } from "vite";

export default defineConfig({
  root: path.resolve(import.meta.dirname, ".."),
  clearScreen: false,
  resolve: {
    alias: {
      "@tauri-apps/api/core": path.resolve(import.meta.dirname, "mock-core.ts"),
      "@tauri-apps/api/event": path.resolve(import.meta.dirname, "mock-event.ts"),
    },
  },
  server: { port: 1430, strictPort: true, fs: { allow: [path.resolve(import.meta.dirname, "../..")] } },
});
