FROM rust:1.100-alpine AS builder

RUN apk add --no-cache musl-dev

WORKDIR /app

# Copy manifests
COPY Cargo.toml Cargo.lock ./

# Copy workspace crates
COPY crates ./crates

# Database backend: sqlite or postgres
ARG FEATURES=sqlite

# Build all workspace crates
RUN cargo build --release --workspace --no-default-features --features ${FEATURES}

# Runtime image
FROM alpine:3.25

RUN apk add --no-cache ca-certificates curl

WORKDIR /app

COPY --from=builder /app/target/release/miniapm /usr/local/bin/
COPY --from=builder /app/target/release/miniapm-admin /usr/local/bin/
COPY --from=builder /app/target/release/miniapm-cli /usr/local/bin/

ENV SQLITE_PATH=/data/miniapm.db
# Note: Don't use VOLUME here - let Docker Swarm/CapRover manage volume mounts

EXPOSE 3000

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s \
  CMD curl -sf http://localhost:3000/health || exit 1

CMD ["miniapm"]
