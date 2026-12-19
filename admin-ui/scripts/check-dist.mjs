import { readFile } from "node:fs/promises";
import { resolve } from "node:path";

const root = resolve(new URL("..", import.meta.url).pathname);
const index = await readFile(resolve(root, "dist/index.html"), "utf8");
const assets = [...index.matchAll(/(?:src|href)="(\/admin\/assets\/[^"]+)"/g)].map((match) => match[1]);

if (!assets.includes("/admin/assets/admin.js") || !assets.includes("/admin/assets/admin.css")) {
  throw new Error("admin-ui/dist/index.html must reference the fixed admin.js and admin.css assets");
}

for (const asset of assets) {
  await readFile(resolve(root, `dist${asset.replace("/admin", "")}`));
}

if (/<script(?![^>]*src=)/i.test(index) || /<style\b/i.test(index)) {
  throw new Error("admin-ui/dist/index.html must keep executable code and styles in external assets");
}
