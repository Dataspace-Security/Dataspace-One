import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  build: {
    // The Go server serves this directory; see api.ConsoleHandler.
    outDir: "dist",
    sourcemap: true,
  },
  server: {
    // In development the console runs on its own port and proxies the API, so
    // the session cookie is same-origin exactly as it is in production.
    proxy: {
      "/api": { target: "http://localhost:8080", changeOrigin: false },
    },
  },
  test: {
    environment: "node",
  },
});
