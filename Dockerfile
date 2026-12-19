FROM rust:1.100-bookworm AS builder

WORKDIR /build

# Build and cache third-party dependencies using only manifest and lockfile.
COPY server/Cargo.toml server/Cargo.lock ./server/
RUN mkdir -p server/src \
    && printf 'fn main() {}\n' > server/src/main.rs \
    && : > server/src/lib.rs \
    && cargo build --release --locked --manifest-path server/Cargo.toml --bin dingo-server \
    && rm -rf server/src

# Copy embedded admin assets and real server sources, then build the release binary.
COPY admin/index.html admin/editor.js ./admin/
COPY admin-ui/dist ./admin-ui/dist
COPY server/src ./server/src
RUN cargo clean --release --manifest-path server/Cargo.toml -p dingo-server \
    && find server/src admin -type f -exec touch {} + \
    && cargo build --release --locked --manifest-path server/Cargo.toml --bin dingo-server \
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
