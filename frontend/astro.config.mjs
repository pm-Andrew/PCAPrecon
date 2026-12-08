import { defineConfig } from "astro/config";

// Production builds are static; development requests to /analyze go to FastAPI.
export default defineConfig({
  output: "static",
  vite: {
    server: {
      proxy: {
        "/analyze": "http://127.0.0.1:8000",
        "/osi/analyze": "http://127.0.0.1:8000",
        "/security/analyze": "http://127.0.0.1:8000",
      },
    },
  },
});
