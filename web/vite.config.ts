import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The Rust server serves the production build (dist/). In `npm run dev`,
// API calls are proxied to it on :8080.
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      "/api": "http://localhost:8080",
    },
  },
});
