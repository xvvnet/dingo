FROM node:24-bookworm-slim AS admin-builder

WORKDIR /build/admin-ui

# Install the pinned pnpm version from package.json and locked frontend dependencies.
COPY admin-ui/package.json admin-ui/pnpm-lock.yaml ./
RUN npm install --global --no-audit --no-fund "$(node -e 'const pm = require("./package.json").packageManager; if (!/^pnpm@\d+\.\d+\.\d+$/.test(pm)) throw new Error("Invalid packageManager: " + pm); console.log(pm);')" \
    && pnpm install --frozen-lockfile

# Build and validate the Vite Solid admin bundle from source (no committed dist).
COPY admin-ui/ ./
RUN pnpm build

FROM rust:1.100-bookworm AS builder

WORKDIR /build

# Build and cache third-party dependencies using only manifest and lockfile.
COPY server/Cargo.toml server/Cargo.lock ./server/
RUN mkdir -p server/src \
    && printf 'fn main() {}\n' > server/src/main.rs \
    && : > server/src/lib.rs \
    && printf 'fn main() {}\n' > server/build.rs \
    && cargo build --release --locked --manifest-path server/Cargo.toml --bin dingo-server \
    && rm -rf server/src server/build.rs

# Copy built admin assets and real server sources, then embed prebuilt assets into the release binary.
COPY --from=admin-builder /build/admin-ui/dist ./admin-ui/dist
COPY server/build.rs ./server/build.rs
COPY server/src ./server/src
RUN cargo clean --release --manifest-path server/Cargo.toml -p dingo-server \
    && find server/src server/build.rs admin-ui/dist -type f -exec touch {} + \
    && DINGO_ADMIN_PREBUILT=1 cargo build --release --locked --manifest-path server/Cargo.toml --bin dingo-server \
    && strip server/target/release/dingo-server

COPY scripts/notices.py ./scripts/
RUN python3 scripts/notices.py server > THIRD_PARTY_NOTICES.txt

FROM debian:bookworm-slim AS runtime

RUN groupadd --gid 10001 dingo \
    && useradd --uid 10001 --gid dingo --home-dir /data --no-create-home --no-log-init --shell /usr/sbin/nologin dingo \
    && install -d -o 10001 -g 10001 -m 0700 /data

COPY --from=builder /build/server/target/release/dingo-server /usr/local/bin/dingo-server
COPY --from=builder /build/THIRD_PARTY_NOTICES.txt /usr/share/doc/dingo-server/
COPY LICENSE /usr/share/doc/dingo-server/

ENV DINGO_SERVER_DATA_DIR=/data \
    DINGO_SERVER_BIND=0.0.0.0:8787

WORKDIR /data
VOLUME ["/data"]
EXPOSE 8787

USER 10001:10001
STOPSIGNAL SIGTERM

ENTRYPOINT ["/usr/local/bin/dingo-server"]
CMD ["serve"]
