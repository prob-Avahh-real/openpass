import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const isTauri = Boolean(
  (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env
    ?.TAURI_ENV_PLATFORM
);

export default defineConfig({
  plugins: [react()],
  // Relative asset URLs keep WASM/JS loading inside the Tauri custom protocol.
  base: isTauri ? "./" : "/",
  clearScreen: false,
  server: {
    port: 5173,
    strictPort: true,
  },
  envPrefix: ["VITE_", "TAURI_"],
  build: {
    outDir: "dist",
    sourcemap: false,
    target: "es2022",
  },
});
