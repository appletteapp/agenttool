/// <reference types="vitest/config" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const api = { target: process.env.SEALANT_API ?? "http://127.0.0.1:8080", changeOrigin: false };

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // Same origin as production (Caddy): the app and /api share one origin.
  server: { host: "127.0.0.1", port: 5173, strictPort: true, proxy: { "/api": api, "/healthz": api } },
  preview: { host: "127.0.0.1", port: 4173, strictPort: true, proxy: { "/api": api, "/healthz": api } },
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}", "test/**/*.test.{ts,tsx}"],
    setupFiles: ["test/setup.ts"],
  },
});
