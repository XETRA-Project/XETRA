import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// /api 요청은 사건 API로 전달. 컨테이너에서는 API_PROXY=http://api:8000 (docker-compose.yml)
export default defineConfig({
  plugins: [react()],
  server: {
    host: "0.0.0.0",
    port: 5173,
    proxy: { "/api": process.env.API_PROXY ?? "http://localhost:8000" },
  },
});
