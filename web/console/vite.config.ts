import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import fs from "node:fs";
import path from "node:path";

// CONSOLE_BASE mounts the console under a path, for a deployment that serves
// a website at the root of the same origin (dssone-server -console-path=/app
// with a build made with CONSOLE_BASE=/app/). Unset, the console owns "/"
// exactly as before.
const base = process.env.CONSOLE_BASE || "/";

/** node_modules' real path when it is a symlink elsewhere; none otherwise. */
function realNodeModules(): string[] {
  try {
    const link = path.resolve(__dirname, "node_modules");
    const real = fs.realpathSync(link);
    return real === link ? [] : [real];
  } catch {
    return [];
  }
}

export default defineConfig({
  base,
  plugins: [react(), tailwindcss()],
  resolve: {
    // `@/*` -> `src/*`, matching the tsconfig paths so shadcn imports resolve
    // identically in Vite and the type-checker.
    alias: { "@": path.resolve(__dirname, "./src") },
  },
  build: {
    // The Go server serves this directory; see api.ConsoleHandler.
    outDir: "dist",
    sourcemap: true,
    // Never inline assets as data: URIs. The console's Content-Security-Policy
    // allows fonts from 'self' only, and a small font subset inlined by the
    // default 4 KB threshold is refused by the browser with a console error.
    assetsInlineLimit: 0,
  },
  server: {
    // A worktree's node_modules may be a symlink into another checkout; Vite
    // resolves it to its real path, which is outside this project, and then
    // refuses the Geist font files with a 403 on every page load. Allow the
    // real node_modules alongside the project itself (development only).
    fs: { allow: [__dirname, ...realNodeModules()] },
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
