# syntax=docker/dockerfile:1

# ---- Build stage -----------------------------------------------------------
# Static musl build so the runtime image can be distroless/static.
FROM rust:1-bookworm AS builder

# Cargo features to build with, e.g. FEATURES=whatsapp or FEATURES=whatsapp-voip.
# Empty (default) builds the mock engine only.
ARG FEATURES=""

RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools pkg-config \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add x86_64-unknown-linux-musl

WORKDIR /build

# Copy the full source tree (the embedded UI lives in src/ui).
COPY . .

RUN if [ -n "$FEATURES" ]; then \
      cargo build --release --target x86_64-unknown-linux-musl \
        --features "$FEATURES"; \
    else \
      cargo build --release --target x86_64-unknown-linux-musl; \
    fi \
    && cp target/x86_64-unknown-linux-musl/release/wa-rust-api /wa-rust-api \
    && strip /wa-rust-api

# ---- Runtime stage ---------------------------------------------------------
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /wa-rust-api /usr/local/bin/wa-rust-api

# Listen on all interfaces inside the container; publish the host port on
# loopback only (see docker-compose.yml) and terminate TLS in a proxy.
ENV WA_BIND=0.0.0.0:8080 \
    WA_DATA_DIR=/data \
    WA_ENGINE=mock

VOLUME ["/data"]
EXPOSE 8080

# distroless "nonroot" user (uid 65532). If you bind-mount a host directory
# over /data instead of using a named volume, chown it to 65532:65532 first.
USER nonroot

ENTRYPOINT ["/usr/local/bin/wa-rust-api"]
CMD ["serve"]
