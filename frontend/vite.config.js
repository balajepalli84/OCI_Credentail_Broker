import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Built assets are served by the broker Function (behind API Gateway).
// Relative base so the UI works under any API Gateway path prefix.
export default defineConfig({
  plugins: [react()],
  base: "./",
  build: {
    outDir: "../backend/app/static",
    emptyOutDir: true,
    sourcemap: false,
    modulePreload: { polyfill: false },   // no inline scripts: strict CSP
  },
  server: {
    proxy: { "/api": "http://127.0.0.1:8080", "/auth": "http://127.0.0.1:8080" },
  },
});
