import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";
import { dirname } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  root: here,
  plugins: [react()],
  server: {
    port: 5173,
    // The server refuses foreign Host/Origin values (DNS rebinding, CSRF), so the dev proxy must present
    // itself as the server's own address. Open the dev UI once as http://localhost:5173/#token=<contents of ~/.reflexion-recover/ui-token>.
    proxy: {
      "/api": { target: "http://127.0.0.1:4310", changeOrigin: true, headers: { Origin: "http://127.0.0.1:4310" } },
      "/ws": { target: "ws://127.0.0.1:4310", ws: true, changeOrigin: true, headers: { Origin: "http://127.0.0.1:4310" } },
    },
  },
  build: { outDir: "dist", emptyOutDir: true },
});
