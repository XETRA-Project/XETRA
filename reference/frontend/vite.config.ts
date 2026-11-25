import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// 개발 중 /api 요청은 사건 API(8000)로 전달
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { "/api": "http://localhost:8000" } },
});
