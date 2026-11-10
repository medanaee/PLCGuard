import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwind from "@tailwindcss/vite";
import { resolve } from "node:path";

export default defineConfig({
  plugins: [react(), tailwind()],
  clearScreen: false,
  server: { port: 1430, strictPort: true },
  build: {
    target: "es2021",
    rollupOptions: { input: { main: resolve(__dirname, "index.html") } },
  },
});
