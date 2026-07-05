# syntax=docker/dockerfile:1
#
# Multi-stage build for Relay (sovereign OpenAI-compatible LLM gateway).
#   - builder: rust:1.96-slim (Debian trixie).
#   - runtime: debian:trixie-slim (matching glibc), non-root, ca-certificates.
#
# Like loom/sanctum, Relay links NO OpenSSL: reqwest uses `rustls-tls` and sqlx uses `rustls`, so
# the binary depends only on glibc — no libssl in either stage. `ca-certificates` is present so the
# rustls client can verify the upstream model gateway's TLS chain. The container HEALTHCHECK uses
# the built-in `relay healthcheck` subcommand, so no extra HTTP tool is needed in the image.

FROM rust:1.96-slim AS builder
WORKDIR /build

# Cache the dependency graph first: build a throwaway lib/bin against the real manifest so
# `cargo build` only recompiles our crate when src/ changes, not the whole tree.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN mkdir -p src \
    && echo 'fn main() {}' > src/main.rs \
    && echo '' > src/lib.rs \
    && cargo build --release --bin relay \
    && rm -rf src

# Now build the real binary. static/ + templates/ are include_str!'d into the binary, so they must
# be present at compile time.
COPY src ./src
COPY static ./static
COPY templates ./templates
RUN touch src/main.rs src/lib.rs \
    && cargo build --release --bin relay \
    && strip target/release/relay

FROM debian:trixie-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Non-root runtime user (no shell, no home writes needed).
RUN useradd --system --uid 10001 --user-group --no-create-home relay
COPY --from=builder /build/target/release/relay /usr/local/bin/relay

USER relay
# Default in-container bind; overridable at runtime.
ENV BIND_ADDR=0.0.0.0:9080
EXPOSE 9080

# Dependency-free liveness probe -> GET /healthz on the loopback, exit 0/1.
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 \
    CMD ["relay", "healthcheck"]

ENTRYPOINT ["relay"]
