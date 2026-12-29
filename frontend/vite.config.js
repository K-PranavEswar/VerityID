import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";
const proxy = {
  "/api": process.env.VERITY_API_ORIGIN || "http://127.0.0.1:8000",
};
export default defineConfig({
  plugins: [react()],
  optimizeDeps: { include: ["snarkjs","circomlibjs"] },
  resolve: { alias: { circomlibjs: fileURLToPath(new URL("./node_modules/circomlibjs/src/poseidon_wasm.js", import.meta.url)) } },
  server: { host: "127.0.0.1", proxy },
  preview: { host: "127.0.0.1", proxy },
});
