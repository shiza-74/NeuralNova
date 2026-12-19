import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Development server on http://localhost:3000 (SDD 3.6: CORS for localhost:3000).
// /api and /ws are forwarded to the FastAPI backend on port 8000, so the browser
// only talks to one address (no CORS problems, works with localhost and 127.0.0.1).
const BACKEND = "http://127.0.0.1:8000";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 3000,
    strictPort: true,
    proxy: {
      "/api": { target: BACKEND, changeOrigin: true },
      "/ws": { target: BACKEND, ws: true, changeOrigin: true },
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: "./src/setupTests.js",
  },
});
