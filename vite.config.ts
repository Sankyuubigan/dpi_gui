import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { assertTauriProdEmbedded } from "@my-tauri-plugins/web-ui-utils/tauri-prod-guard";

export default defineConfig(({ command }) => {
  // Production-фронтенд обязан встраиваться в Tauri-бинарник: без
  // custom-protocol release-сборка откроет localhost:1420 и покажет
  // ERR_CONNECTION_REFUSED, если Vite dev-сервер не запущен (25.12.26).
  if (command === "build") {
    assertTauriProdEmbedded(process.cwd());
  }
  return {
    plugins: [react()],
    clearScreen: false,
    server: {
      port: 1420,
      strictPort: true,
    },
    envPrefix: ["VITE_", "TAURI_"],
    build: {
      target: ["es2021", "chrome100", "safari13"],
      minify: !process.env.TAURI_DEBUG ? "esbuild" : false,
      sourcemap: !!process.env.TAURI_DEBUG,
    },
  };
});