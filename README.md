# Dingo

Dingo is a native macOS proxy client with a self-hosted web dashboard for managing servers, routing rules, and users.

## Admin UI

Use Node.js 24 and the pnpm version pinned in [package.json](admin-ui/package.json). From the repository root, run

```sh
pnpm --dir admin-ui install --frozen-lockfile
pnpm --dir admin-ui dev
```

Open `/admin/` on the Vite development server. Requests to `/admin/api/` go to the local Dingo Server at `http://127.0.0.1:8787`. Set `DINGO_ADMIN_DEV_SERVER` to use another address. Enable the server's Admin API with `DINGO_ADMIN_TOKEN` and enter the token on the sign-in page.

Run `pnpm --dir admin-ui check`, `pnpm --dir admin-ui test` and `pnpm --dir admin-ui build` to type-check, test and build the static site.

Cargo installs the locked dependencies and runs the Vite build when Admin sources change. CI and Docker build the site first and set `DINGO_ADMIN_PREBUILT=1` for Cargo to consume `admin-ui/dist/`. The resulting `dingo-server` binary serves the embedded dashboard at `/admin/`. Node.js and pnpm are build-time dependencies only.

To test the embedded site with a temporary database and Chromium, run

```sh
cargo build --locked --manifest-path server/Cargo.toml
pnpm --dir admin-ui exec playwright install --only-shell chromium
pnpm --dir admin-ui smoke ../server/target/debug/dingo-server
```
