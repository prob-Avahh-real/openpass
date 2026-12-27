import { copyFileSync, mkdirSync } from "node:fs";
import { resolve } from "node:path";
import * as esbuild from "esbuild";

const root = resolve(import.meta.dirname, "..");
const dist = resolve(root, "dist");
mkdirSync(dist, { recursive: true });

await Promise.all([
  esbuild.build({
    entryPoints: [resolve(root, "src/background.ts")],
    bundle: true,
    format: "esm",
    target: "es2022",
    outfile: resolve(dist, "background.js"),
  }),
  esbuild.build({
    entryPoints: [resolve(root, "src/popup.ts")],
    bundle: true,
    format: "esm",
    target: "es2022",
    outfile: resolve(dist, "popup.js"),
  }),
]);

copyFileSync(resolve(root, "public/manifest.json"), resolve(dist, "manifest.json"));
copyFileSync(resolve(root, "public/popup.html"), resolve(dist, "popup.html"));
copyFileSync(
  resolve(root, "../../crates/vault-wasm/pkg/vault_wasm_bg.wasm"),
  resolve(dist, "vault_wasm_bg.wasm")
);
console.log("Built OpenPass MV3 extension (with vault_wasm_bg.wasm) -> apps/extension/dist");
