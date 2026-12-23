/// <reference types="vitest" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
const target = process.env.VITE_API_TARGET || "http://localhost:8000";
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { "/api": target, "/ws": { target, ws: true } } },
  build: { chunkSizeWarningLimit: 1500 },
  test: { environment: "jsdom", globals: true, setupFiles: "./src/test-setup.ts" },
});
