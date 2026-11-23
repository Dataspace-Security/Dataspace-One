import { defineConfig, mergeConfig } from "vite";
import base from "./vite.config";

// Local preview only (not committed): proxy the API to the running
// preview server on 127.0.0.1:18681.
export default mergeConfig(
  base,
  defineConfig({
    server: {
      port: 18690,
      strictPort: true,
      proxy: {
        "/api": { target: "http://127.0.0.1:18681", changeOrigin: false },
      },
    },
  }),
);
