import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/auth": "http://127.0.0.1:8000",
      "/files": "http://127.0.0.1:8000",
      "/jobs": "http://127.0.0.1:8000",
      "/me": "http://127.0.0.1:8000",
      "/admin": "http://127.0.0.1:8000",
      "/users": "http://127.0.0.1:8000",
      "/health": "http://127.0.0.1:8000",
      "/openapi.json": "http://127.0.0.1:8000",
      "/docs": "http://127.0.0.1:8000",
      "/redoc": "http://127.0.0.1:8000",
    },
  },
});
