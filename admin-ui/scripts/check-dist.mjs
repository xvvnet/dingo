import { readFile, readdir, stat } from "node:fs/promises";
import { join } from "node:path";

const dist = join(import.meta.dirname, "../dist");
const index = await readFile(join(dist, "index.html"), "utf8");
const assets = Array.from(index.matchAll(/(?:src|href)="([^"]+)"/g), ([, url]) => url);
if (!index.includes('<div id="root"></div>')) {
  throw new Error("Expected an empty Solid mount point");
}

if (!assets.some(url => url.endsWith(".js")) || !assets.some(url => url.endsWith(".css"))) {
  throw new Error("The production shell must load external JS and CSS");
}
if (/<script(?![^>]*src=)/i.test(index) || /<style\b/i.test(index)) {
  throw new Error("Inline scripts or styles would violate the Admin content security policy");
}
// Vite emits lazy route chunks that the HTML entry point does not reference directly.
const files = await readdir(join(dist, "assets"));
const urls = new Set([...assets, ...files.map(name => "/admin/assets/" + name)]);
for (const url of urls) {
  if (!/^\/admin\/assets\/[\w.-]+-[\w-]{8}\.\w+$/.test(url)) {
    throw new Error("Expected a versioned local Admin asset, got " + url);
  }
  const file = await stat(join(dist, url.slice("/admin/".length)));
  if (!file.isFile() || !file.size) throw new Error("Invalid Admin asset " + url);
}
