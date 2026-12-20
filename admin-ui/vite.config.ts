import { defineConfig } from "vitest/config";
import solid from "vite-plugin-solid";

export default defineConfig({
  base: "/admin/",
  plugins: [solid()],
  server: {
    proxy: {
      "/admin/api/": process.env.DINGO_ADMIN_DEV_SERVER || "http://127.0.0.1:8787",
    },
  },
  build: {
    assetsInlineLimit: 0,
    license: { fileName: "admin-notices.md" },
  },
  test: { environment: "node" },
});
